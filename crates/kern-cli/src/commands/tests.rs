//! Unit tests for `commands`, moved out of `mod.rs` so the module that implements every verb is
//! not also the file that holds their tests. Nothing here changed in the move except `crate::commands::`,
//! which now names one level further out (`crate::commands`) because the parent of these modules
//! is this file rather than `mod.rs`.
//!
//! A child module still reaches its ancestors' private items, so the tests assert on exactly the
//! internals they did before, without widening one item's visibility.

/// The account lookups against an image's layers, the one source most of these tests build: the
/// shape `kern box` calls them in, kept here so each assertion reads as one line.
#[cfg(test)]
pub(super) mod layered {
    use crate::commands::{resolve_user, supplementary_gids, user_home, Accounts};

    pub(crate) fn resolve_image_user(spec: &str, lower: &[String]) -> Option<(u32, u32)> {
        resolve_user(spec, &Accounts::Layers(lower))
    }

    pub(crate) fn image_supplementary_gids(spec: &str, lower: &[String]) -> Vec<u32> {
        supplementary_gids(spec, &Accounts::Layers(lower))
    }

    pub(crate) fn image_group_add(names: &[&str], lower: &[String]) -> Result<Vec<u32>, String> {
        let names: Vec<String> = names.iter().map(|n| (*n).to_string()).collect();
        crate::commands::imagecache::group_add_gids(&names, &Accounts::Layers(lower))
    }

    pub(crate) fn image_user_home(uid: u32, lower: &[String]) -> String {
        user_home(uid, &Accounts::Layers(lower))
    }
}

/// THE SWAP ALLOWANCE A SERVICE GETS, and the retraction of a decision taken on a false premise.
///
/// `memory.swap.max = 0` was chosen as "stricter, and said so", believing a rootless runtime had to.
/// MEASURED: podman 4.9.3, rootless, gives `max`/`max` with no memory key and `256m`/`256m` with
/// `--memory 256m`, exactly as Docker 29.6.2 does. It did not have to. And kern's own ceiling is the
/// host's RAM, so the box was never bounded either: not strict, not Docker, and silent, since no
/// warning names it.
///
/// The three rules are the two references' measured behaviour, and the fourth case is the host that
/// has no swap to give.
#[test]
fn a_service_gets_the_swap_allowance_docker_and_podman_give_it() {
    use crate::commands::service_swap_allowance;
    const HOST_SWAP: u64 = 25_322_442_752;

    // Nothing written: the machine's own swap, which is the bound Docker's `max` amounts to and the
    // same decision the build path already took.
    assert_eq!(
        service_swap_allowance(None, None, Some(HOST_SWAP)),
        Some(HOST_SWAP.to_string())
    );
    // `mem_limit: 256m` and nothing else: the allowance EQUALS the limit, which is the 2x total
    // Docker gives, so a file tuned against Docker keeps its headroom.
    assert_eq!(
        service_swap_allowance(None, Some("256m"), Some(HOST_SWAP)),
        Some((256 * 1024 * 1024).to_string())
    );
    // `memswap_limit` written: untouched, because the parser has already turned Docker's TOTAL into
    // the v2 swap-only figure by subtraction.
    assert_eq!(
        service_swap_allowance(Some("512m"), Some("256m"), Some(HOST_SWAP)),
        None
    );
    // A host with no swap has nothing to allow. Writing `0` here would restate the defect.
    assert_eq!(service_swap_allowance(None, None, Some(0)), None);
    assert_eq!(service_swap_allowance(None, None, None), None);
    // An unparseable `mem_limit` is left alone rather than guessed at: the box's own flag parser
    // reports it, which is a better error than anything this function could invent.
    assert_eq!(
        service_swap_allowance(None, Some("not-a-size"), Some(HOST_SWAP)),
        None
    );
}

/// THE MEMO FILENAME IS MANY-TO-ONE, AND THE FILE KNOWS IT.
///
/// `expose_memo_name` maps an image reference onto a filename by replacing every character that is
/// not safe in one, so the cache of EXPOSE sets stays readable by a person debugging a wiring
/// decision. Two different references can land on the same name (`a/b:1` and `a_b_1`), which is why
/// the memo's first line is the reference it was written for and a read that does not match it is
/// discarded. This pins both halves: the mapping is stable, and the collision it admits is real
/// rather than hypothetical, so the guard cannot be removed as unnecessary.
#[test]
fn the_expose_memo_name_is_safe_and_its_collisions_are_real() {
    use crate::commands::expose_memo_name;
    assert_eq!(
        expose_memo_name("docker.io/library/redis:7.2-alpine"),
        "docker.io_library_redis_7.2-alpine"
    );
    assert_eq!(expose_memo_name("alpine:3.19"), "alpine_3.19");
    // Nothing that could leave the directory survives the mapping.
    assert_eq!(expose_memo_name("../../etc/passwd"), ".._.._etc_passwd");
    assert!(!expose_memo_name("a/b:1").contains('/'));
    assert_eq!(
        expose_memo_name("a/b:1"),
        expose_memo_name("a_b_1"),
        "two references share a filename, so the memo must carry the reference it belongs to"
    );
}

/// Does an unwritable directory actually block the unlink of what it holds?
///
/// It does for a normal user, and NOT for root: `CAP_DAC_OVERRIDE` ignores the permission bits, so a
/// plain `remove_dir_all` over a `0o555` directory SUCCEEDS there. Two tests below pin a bug whose
/// fixture is exactly such a directory, and as root that fixture stops reproducing the bug: they
/// failed on an Ubuntu-as-root host with "the fixture no longer reproduces the bug", which is the
/// fixture reporting itself, not the code under test misbehaving.
///
/// Gated on the EUID rather than on a trial removal. A trial would ask the same question the positive
/// control asks, so using it as the gate would make the control vacuous: an environment where
/// `remove_dir_all` wrongly succeeded would silently disarm the very assertion that would have caught
/// it. The EUID is an independent, named cause that no defect in `remove_tree_forced` can produce.
fn permission_bits_block_unlink() -> bool {
    // SAFETY: `geteuid` takes no arguments, touches no memory and cannot fail.
    unsafe { libc::geteuid() != 0 }
}

#[cfg(test)]
mod helper_signal_guard_tests {
    use crate::commands::*;

    /// Run `body` in a child that has its OWN process group, and report how it ended.
    ///
    /// THE ISOLATION IS THE TEST'S POINT, not a convenience. What is under test is code that, if the
    /// guard were missing, calls `kill(0, SIGKILL)` or `kill(-1, SIGKILL)` - "my whole process group"
    /// and "every process I may signal". Running that in the test process would take the cargo test
    /// harness down with it and, on a developer machine, whatever else the user owns. `setsid` first
    /// bounds the blast radius to this one child, so a missing guard shows up as a dead child instead
    /// of a dead session.
    ///
    /// Returns `Some(code)` for a normal exit and `None` when a signal ended it.
    fn in_own_group(body: impl FnOnce()) -> Option<i32> {
        let child = unsafe { libc::fork() };
        assert!(child >= 0, "fork failed, so this test measured nothing");
        if child == 0 {
            unsafe { libc::setsid() };
            body();
            unsafe { libc::_exit(0) };
        }
        let mut status = 0i32;
        let waited = unsafe { libc::waitpid(child, &mut status, 0) };
        assert_eq!(waited, child, "waitpid did not return this child");
        if libc::WIFEXITED(status) {
            Some(libc::WEXITSTATUS(status))
        } else {
            None
        }
    }

    /// `signal_helper` MAY NOT SIGNAL ANYTHING WHEN HANDED A NON-POSITIVE PID.
    ///
    /// A failed `fork` returns -1, and three helpers here used to pass that straight to `libc::kill`.
    /// `kill(-1, sig)` signals every process the caller may signal; `kill(0, sig)` signals the
    /// caller's process group. Both are reachable exactly when a fork fails, which is when a host is
    /// already under `RLIMIT_NPROC` or memory pressure - a machine running many boxes, not an idle
    /// one.
    #[test]
    fn signal_helper_refuses_a_non_positive_pid_and_still_delivers_a_real_one() {
        // The child survives BOTH refusals: if either forwarded to `kill`, SIGKILL would have ended
        // its group (which is itself alone) and the exit status would be a signal, not a code.
        assert_eq!(
            in_own_group(|| {
                let a = signal_helper(0, libc::SIGKILL);
                let b = signal_helper(-1, libc::SIGKILL);
                // 0 = both refused, as expected; 3 = one of them returned true.
                unsafe { libc::_exit(i32::from(a) + 2 * i32::from(b)) };
            }),
            Some(0),
            "signal_helper forwarded a non-positive pid to kill"
        );

        // POSITIVE CONTROL: it does deliver to a real pid. Without this the assertion above would
        // also pass on a `signal_helper` that always returns false and never signals anything.
        let child = unsafe { libc::fork() };
        assert!(child >= 0, "fork failed");
        if child == 0 {
            unsafe {
                libc::pause();
                libc::_exit(0)
            };
        }
        assert!(
            signal_helper(child, libc::SIGKILL),
            "signal_helper refused a live pid, so the refusals above prove nothing"
        );
        let mut st = 0i32;
        unsafe { libc::waitpid(child, &mut st, 0) };
        assert!(
            libc::WIFSIGNALED(st),
            "the control child should have died by signal"
        );
    }

    /// `signal_box`'s FALLBACK MAY NOT SIGNAL WHEN THERE IS NO PID 1 YET.
    ///
    /// A box is registered with `pid1: 0` and re-registered once its init exists. In that window the
    /// recorded value is 0, `pidfd_open` on it fails so the `kill` fallback is taken, and
    /// `init_catches_signal` returns `true` for `pid1 <= 0`, so the graceful arm is entered rather
    /// than skipped. A `kern stop` landing there would have sent the stop signal, and then SIGKILL,
    /// to the stopper's own process group.
    #[test]
    fn signal_box_refuses_a_box_with_no_pid1_recorded_yet() {
        assert_eq!(
            in_own_group(|| unsafe {
                // pidfd < 0 forces the `kill` fallback, which is the branch with the hazard.
                signal_box(-1, 0, libc::SIGKILL);
                signal_box(-1, -1, libc::SIGKILL);
            }),
            Some(0),
            "signal_box signalled its caller's process group for a box with no pid1"
        );
    }
}

#[cfg(test)]
mod run_as_policy_tests {
    use crate::commands::*;
    use crate::error::Error;

    /// A resolver that knows exactly two specs, so a miss is a miss for a KNOWN reason.
    fn only_known(spec: &str) -> Option<(u32, u32)> {
        match spec {
            "app" => Some((1000, 0)),
            "0" => Some((0, 0)),
            _ => None,
        }
    }

    /// AN IMAGE `USER` THE IMAGE CANNOT RESOLVE IS AN ERROR, NOT A QUIET PROMOTION TO BOX ROOT.
    ///
    /// It used to return `None` after printing a note on stderr, so the workload ran as the box's
    /// root: an image whose entire purpose was to drop privilege got the opposite of what it asked
    /// for, and the only evidence was one line above the workload's own output. A field test on
    /// `dev` reported it as "runs as 0:0, not an error" without mentioning the note at all, which is
    /// the whole argument against a warning in this position.
    ///
    /// Docker refuses the same input (`unable to find user X: no matching entries in passwd file`).
    #[test]
    fn an_unresolvable_image_user_fails_closed_instead_of_running_as_box_root() {
        let err = resolve_run_as(None, Some("1000:nosuchgroup"), &only_known)
            .expect_err("an image USER that cannot be resolved must not start the box");
        let Error::Sandbox(msg) = err else {
            panic!("the refusal must be a sandbox error the caller reports as such");
        };
        assert!(
            msg.contains("1000:nosuchgroup"),
            "the message must quote the spec that could not be resolved: {msg}"
        );
        assert!(
            msg.contains("--user"),
            "and it must name the way out, which is the flag: {msg}"
        );

        // POSITIVE CONTROL: the same call with a spec the image DOES resolve still starts, so the
        // assertion above is about resolution failing and not about the arm being unreachable.
        assert_eq!(
            resolve_run_as(None, Some("app"), &only_known).unwrap(),
            Some((1000, 0))
        );
    }

    /// The three shapes that must NOT become an error, or the change would break every image that
    /// works today.
    #[test]
    fn an_absent_or_empty_user_still_leaves_the_box_as_root() {
        // Nothing asked: no flag, no image USER.
        assert_eq!(resolve_run_as(None, None, &only_known).unwrap(), None);
        // An image config carrying an empty string said nothing; it did not ask for "".
        assert_eq!(resolve_run_as(None, Some(""), &only_known).unwrap(), None);
        // The escape hatch is explicit rather than implicit: ask for root and you get it.
        assert_eq!(
            resolve_run_as(Some("0"), Some("app"), &only_known).unwrap(),
            Some((0, 0))
        );
    }

    /// The flag wins over the image, and its own miss keeps its own sentence: the caller asked for
    /// something specific, so the message must not talk about what the image requested.
    #[test]
    fn the_flag_overrides_the_image_and_keeps_its_own_refusal_message() {
        assert_eq!(
            resolve_run_as(Some("app"), Some("1000:nosuchgroup"), &only_known).unwrap(),
            Some((1000, 0)),
            "an explicit --user must be honoured even when the image's own USER is unresolvable"
        );

        let Err(Error::Sandbox(msg)) = resolve_run_as(Some("ghost"), Some("app"), &only_known)
        else {
            panic!("an explicit --user that cannot be resolved is an error");
        };
        assert!(msg.starts_with("--user 'ghost'"), "wrong sentence: {msg}");
        assert!(
            !msg.contains("the image requests"),
            "the flag's refusal must not blame the image: {msg}"
        );
    }
}

#[cfg(test)]
mod image_user_resolution_tests {
    use super::layered::*;
    use crate::commands::*;

    /// `f` on another thread, or `None` if it has not answered within `secs`: a read that blocks turns
    /// a test red instead of hanging the suite. The stuck thread is left behind; the test binary ends.
    fn within<T: Send + 'static>(secs: u64, f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(std::time::Duration::from_secs(secs)).ok()
    }

    /// A directory as an `O_PATH` dirfd, the shape `/proc/<pid1>/root` is opened in.
    fn dirfd(dir: &std::path::Path) -> std::os::fd::OwnedFd {
        use std::os::fd::FromRawFd;
        let c = std::ffi::CString::new(dir.to_string_lossy().as_bytes()).unwrap();
        let fd = unsafe {
            libc::open(
                c.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        assert!(fd >= 0, "open {dir:?}");
        unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) }
    }

    /// A BOX'S ROOT RESOLVES ITS OWN SYMLINKS INSIDE ITSELF. `kern exec -u` reads the account files of a
    /// running box through its root, and the code in the box writes them. An absolute symlink means
    /// the BOX's path: one aimed at a host file that defines the name finds nothing, and one aimed at
    /// a file the box does have finds that.
    ///
    /// MEASURED live, with the read done through the plain path instead: a box that linked its
    /// `/etc/passwd` to a host file got `kern exec -u victim` running as the uid that HOST file gave.
    #[test]
    fn a_box_root_resolves_account_symlinks_inside_the_box() {
        use std::os::fd::AsFd;
        let root = std::env::temp_dir().join(format!("kern-acct-root-{}", std::process::id()));
        let host = std::env::temp_dir().join(format!("kern-acct-host-{}", std::process::id()));
        std::fs::create_dir_all(root.join("etc")).unwrap();
        std::fs::write(&host, "victim:x:4242:4242::/:/bin/sh\n").unwrap();
        std::os::unix::fs::symlink(&host, root.join("etc/passwd")).unwrap();
        let fd = dirfd(&root);
        let accounts = Accounts::of_box_root(fd.as_fd()).unwrap();
        assert_eq!(
            resolve_user("victim", &accounts),
            None,
            "resolved through the host file"
        );
        // No passwd inside the box at all: a numeric uid still resolves (group 0), a name does not.
        assert_eq!(resolve_user("4242", &accounts), Some((4242, 0)));

        // The same absolute link, with the box holding a file at that path: found, inside the box.
        let inside = root.join(host.strip_prefix("/").unwrap());
        std::fs::create_dir_all(inside.parent().unwrap()).unwrap();
        std::fs::write(&inside, "app:x:777:778::/home/app:/bin/sh\n").unwrap();
        let accounts = Accounts::of_box_root(fd.as_fd()).unwrap();
        assert_eq!(resolve_user("app", &accounts), Some((777, 778)));
        assert_eq!(user_home(777, &accounts), "/home/app");
        assert_eq!(resolve_user("victim", &accounts), None);

        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_file(&host);
    }

    /// A FIFO IS NO ACCOUNT FILE, in an image layer or in a box. Opening one for reading waits for a
    /// writer, and the party that put it there decides whether one ever comes: `kern box` resolving
    /// an image's `USER` and `kern exec -u` resolving a name both stopped dead on it. MEASURED in a
    /// live box: `mkfifo /etc/passwd`, and `kern exec -u` waited until the run was killed.
    #[test]
    fn a_fifo_at_etc_passwd_answers_none_at_once_from_a_layer_and_from_a_box() {
        use std::os::fd::AsFd;
        let root = std::env::temp_dir().join(format!("kern-acct-fifo-{}", std::process::id()));
        std::fs::create_dir_all(root.join("etc")).unwrap();
        let fifo =
            std::ffi::CString::new(root.join("etc/passwd").to_string_lossy().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o644) }, 0, "mkfifo");
        let lower = vec![root.to_string_lossy().into_owned()];
        let layered = within(10, move || resolve_image_user("app", &lower));
        assert_eq!(
            layered,
            Some(None),
            "a layer's FIFO held the read past 10 s, or resolved"
        );
        // FROM A BOX IT IS AN ERROR THAT SAYS WHAT IT IS, not "no such user": `kern exec -u` names
        // the cause rather than sending the reader to look for an account.
        let fd = dirfd(&root);
        let boxed = within(10, move || {
            Accounts::of_box_root(fd.as_fd())
                .err()
                .map(|e| e.to_string())
        });
        let said = boxed.expect("a box's FIFO held the read past 10 s");
        assert!(
            said.as_deref()
                .is_some_and(|m| m.contains("/etc/passwd") && m.contains("not a regular file")),
            "{said:?}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// AN ACCOUNT FILE PAST THE BOUND IS NOT PARSED, and a device is not read at all: `/dev/zero` never
    /// ends. The size is the one `fstat` reports on the open file; a sparse file costs nothing to make.
    #[test]
    fn an_oversized_or_non_regular_account_file_is_not_read() {
        let root = std::env::temp_dir().join(format!("kern-acct-big-{}", std::process::id()));
        std::fs::create_dir_all(root.join("etc")).unwrap();
        let big = root.join("etc/passwd");
        std::fs::write(&big, "big:x:1:1::/:/bin/sh\n").unwrap();
        let lower = vec![root.to_string_lossy().into_owned()];
        assert_eq!(
            resolve_image_user("big", &lower),
            Some((1, 1)),
            "the control"
        );
        std::fs::OpenOptions::new()
            .write(true)
            .open(&big)
            .unwrap()
            .set_len(9 << 20)
            .unwrap();
        assert_eq!(resolve_image_user("big", &lower), None);
        {
            use std::os::fd::AsFd;
            let fd = dirfd(&root);
            let said = Accounts::of_box_root(fd.as_fd())
                .err()
                .map(|e| e.to_string());
            assert!(
                said.as_deref().is_some_and(|m| m.contains("larger than")),
                "{said:?}"
            );
        }
        let zero = std::fs::File::open("/dev/zero").unwrap();
        let said = crate::openat2::read_regular(&zero, 1 << 20)
            .err()
            .map(|e| e.to_string());
        assert_eq!(said.as_deref(), Some("not a regular file"));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A box's `config.User` given by NAME (e.g. memcached's `USER memcache`) must resolve to the image's
    /// own uid/gid the way Docker does - reading the rootfs's `/etc/passwd`/`/etc/group` - not silently
    /// run as box root. This is the fix for the class that killed memcached, unprivileged nginx, etc.
    #[test]
    fn resolves_user_name_uid_gid_group_and_numerics_from_the_image() {
        let root = std::env::temp_dir().join(format!("kern-usr-{}", std::process::id()));
        let etc = root.join("etc");
        std::fs::create_dir_all(&etc).unwrap();
        std::fs::write(
            etc.join("passwd"),
            "root:x:0:0:root:/root:/bin/sh\nmemcache:x:11211:11211:Memcached:/:/sbin/nologin\n",
        )
        .unwrap();
        std::fs::write(
            etc.join("group"),
            "root:x:0:\nstaff:x:50:\nmemcache:x:11211:\n",
        )
        .unwrap();
        let lower = vec![root.to_string_lossy().into_owned()];

        // bare NAME -> uid AND its passwd primary gid (Docker's rule).
        assert_eq!(resolve_image_user("memcache", &lower), Some((11211, 11211)));
        // NAME:groupname -> uid from passwd, gid from group (overrides the passwd gid).
        assert_eq!(
            resolve_image_user("memcache:staff", &lower),
            Some((11211, 50))
        );
        // NAME:numericgid, and a fully-numeric spec, both parse without the files.
        assert_eq!(resolve_image_user("memcache:99", &lower), Some((11211, 99)));
        assert_eq!(resolve_image_user("root", &lower), Some((0, 0)));
        assert_eq!(resolve_image_user("1000:1000", &lower), Some((1000, 1000)));
        // A name the image does NOT define -> None, so the caller keeps box-root with an honest note.
        assert_eq!(resolve_image_user("ghost", &lower), None);
        assert_eq!(resolve_image_user("memcache:nogroup", &lower), None);
        // No account files at all (a scratch image) -> None, never a wrong uid.
        let empty = std::env::temp_dir().join(format!("kern-usr-empty-{}", std::process::id()));
        std::fs::create_dir_all(&empty).unwrap();
        assert_eq!(
            resolve_image_user("memcache", &[empty.to_string_lossy().into_owned()]),
            None
        );

        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&empty);
    }

    /// HOME IS THE USER'S, NOT A CONSTANT.
    ///
    /// kern exported `HOME=/root` for every box whatever it ran as. MEASURED on
    /// `apache/airflow:3.3.1` (passwd `airflow:x:50000:0:…:/home/airflow`): `airflow version` printed
    /// `ModuleNotFoundError: No module named 'airflow'` under kern and `3.3.1` under podman, because
    /// the tool is installed with `pip install --user` under `$HOME/.local` and the interpreter looks
    /// for its user site-packages relative to HOME. Four of Airflow's own services report unhealthy
    /// on that alone: their checks all invoke `airflow`.
    #[test]
    fn home_comes_from_the_images_passwd_entry_for_the_running_uid() {
        let root = std::env::temp_dir().join(format!("kern-home-{}", std::process::id()));
        let etc = root.join("etc");
        std::fs::create_dir_all(&etc).unwrap();
        std::fs::write(
            etc.join("passwd"),
            "root:x:0:0:root:/root:/bin/sh\nairflow:x:50000:0:First Last,,,:/home/airflow:/bin/bash\nweird:x:7:7::relative/path:/bin/sh\n",
        )
        .unwrap();
        let lower = vec![root.to_string_lossy().into_owned()];

        assert_eq!(image_user_home(50000, &lower), "/home/airflow");
        assert_eq!(image_user_home(0, &lower), "/root");
        // A uid the image does not know gets runc's default user home, never a guess at one.
        assert_eq!(image_user_home(1234, &lower), "/");
        // A passwd entry with a home that is not absolute is not usable as HOME either.
        assert_eq!(image_user_home(7, &lower), "/");
        // No account file at all (a scratch image) is the same answer.
        let empty = std::env::temp_dir().join(format!("kern-home-empty-{}", std::process::id()));
        std::fs::create_dir_all(&empty).unwrap();
        assert_eq!(
            image_user_home(50000, &[empty.to_string_lossy().into_owned()]),
            "/"
        );

        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&empty);
    }

    /// THE GROUPS THE IMAGE PUTS ITS USER IN, and only when the image named no group.
    ///
    /// Elastic's Kibana image is the case: `config.User` is the bare `1000`, its passwd says
    /// `kibana:x:1000:1000` and its group file says `root:x:0:kibana`, so the process belongs to
    /// group 0 as well. Its sibling Elasticsearch image writes `1000:0` outright and gets NO
    /// supplementary group. Both behaviours were measured against podman 4.9.3 on this host before
    /// being written here, and both are runc's `GetExecUser` rule rather than a choice of kern's.
    ///
    /// What it cost: the certificates Elastic's `setup` service writes are `root:root` mode 640, so
    /// with the set cleared Kibana died on `EACCES ... config/certs/ca/ca.crt` while the three
    /// Elasticsearch nodes, which have gid 0 outright, were green.
    /// `--group-add` / compose `group_add:` RESOLVES A NAME IN THE IMAGE, takes a number as it is,
    /// and REFUSES a name the image does not have with docker's sentence. Measured on a Jetson
    /// before it existed: `group_add: [video]` was "ignored (unsupported)".
    #[test]
    fn group_add_resolves_names_in_the_image_and_refuses_an_unknown_one() {
        let root = std::env::temp_dir().join(format!("kern-gadd-{}", std::process::id()));
        let etc = root.join("etc");
        std::fs::create_dir_all(&etc).unwrap();
        std::fs::write(etc.join("group"), "root:x:0:\nvideo:x:44:\nrender:x:107:\n").unwrap();
        let lower = vec![root.to_string_lossy().into_owned()];
        assert_eq!(
            image_group_add(&["video", "1234", "render"], &lower),
            Ok(vec![44, 1234, 107])
        );
        assert_eq!(
            image_group_add(&["video", "44"], &lower),
            Ok(vec![44]),
            "no duplicate"
        );
        let unknown = image_group_add(&["nosuch"], &lower);
        assert!(
            unknown
                .as_ref()
                .is_err_and(|e| e.contains("Unable to find group nosuch")),
            "{unknown:?}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_supplementary_groups_come_from_the_image_and_only_for_a_group_less_user() {
        let root = std::env::temp_dir().join(format!("kern-sgid-{}", std::process::id()));
        let etc = root.join("etc");
        std::fs::create_dir_all(&etc).unwrap();
        std::fs::write(
            etc.join("passwd"),
            "root:x:0:0:root:/root:/bin/sh\nkibana:x:1000:1000::/usr/share/kibana:/bin/sh\n",
        )
        .unwrap();
        std::fs::write(
            etc.join("group"),
            "root:x:0:kibana\nwheel:x:10:kibana,someone\nkibana:x:1000:\nother:x:77:someone\n",
        )
        .unwrap();
        let lower = vec![root.to_string_lossy().into_owned()];

        // A NUMERIC user is resolved to its NAME first, because a member list holds names.
        assert_eq!(image_supplementary_gids("1000", &lower), vec![0, 10]);
        // The same by name.
        assert_eq!(image_supplementary_gids("kibana", &lower), vec![0, 10]);
        // AN EXPLICIT GROUP TAKES THE WHOLE ANSWER: this is the elasticsearch case, and the rule
        // that keeps `--user 1000:1000` from quietly gaining memberships.
        assert!(image_supplementary_gids("1000:0", &lower).is_empty());
        assert!(image_supplementary_gids("kibana:root", &lower).is_empty());
        // A uid the image does not know has no memberships to find, and a name in no member list
        // gets nothing rather than everything.
        assert!(image_supplementary_gids("4242", &lower).is_empty());
        assert!(image_supplementary_gids("root", &lower).is_empty());
        // A scratch image with no account files answers with nothing, never with a guess.
        let empty = std::env::temp_dir().join(format!("kern-sgid-empty-{}", std::process::id()));
        std::fs::create_dir_all(&empty).unwrap();
        assert!(
            image_supplementary_gids("1000", &[empty.to_string_lossy().into_owned()]).is_empty()
        );

        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&empty);
    }

    /// A GROUP FILE THE IMAGE WROTE IS NOT A LIST TO TRUST THE LENGTH OF.
    ///
    /// Two separate costs, both paid in the HOST CLI before the box exists, because this file is read
    /// from the image: a membership repeated `n` times used to be re-scanned linearly for every line
    /// (quadratic in a file that may hold hundreds of thousands of them), and a list longer than
    /// `NGROUPS_MAX` is refused by `setgroups` with `EINVAL`, which `set_user` can only report as
    /// "outside this box's gid map" - a sentence about a cause that is not the cause.
    ///
    /// The duplicate case is the one a real image produces: a user named twice in the same group
    /// file. Both halves are asserted on their OUTPUT, since the cost of the old spelling was time
    /// rather than a wrong answer.
    #[test]
    fn the_image_group_list_is_deduplicated_and_cannot_exceed_what_the_kernel_takes() {
        let root = std::env::temp_dir().join(format!("kern-sgid-many-{}", std::process::id()));
        let etc = root.join("etc");
        std::fs::create_dir_all(&etc).unwrap();
        std::fs::write(etc.join("passwd"), "app:x:1000:1000::/app:/bin/sh\n").unwrap();
        // The same gid named three times, and a second gid once.
        std::fs::write(
            etc.join("group"),
            "a:x:7:app\nb:x:7:app,other\nc:x:7:app\nd:x:8:app\n",
        )
        .unwrap();
        let lower = vec![root.to_string_lossy().into_owned()];
        assert_eq!(
            image_supplementary_gids("app", &lower),
            vec![7, 8],
            "a gid repeated across lines is one membership, in file order"
        );

        // Past the kernel's ceiling the list is CUT, not handed on to be refused whole: a
        // `setgroups` of 70000 gids fails with EINVAL and the workload would get NONE of them.
        let mut big = String::from("app:x:1000:app\n");
        for g in 2000..70000u32 {
            big.push_str(&format!("g{g}:x:{g}:app\n"));
        }
        std::fs::write(etc.join("group"), &big).unwrap();
        let got = image_supplementary_gids("app", &lower);
        assert_eq!(
            got.len(),
            65536,
            "the list stops at NGROUPS_MAX, got {} entries",
            got.len()
        );
        assert_eq!(
            got.first(),
            Some(&1000),
            "file order is kept from the first line"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    /// A NUMERIC `USER` TAKES ITS GROUP FROM THE IMAGE, NOT FROM ITS OWN NUMBER.
    ///
    /// `gid = uid` for anything numeric, which is right only when the image happens to agree. It
    /// usually does not: `USER 1000` with `keycloak:x:1000:0:` in the image's passwd means gid 0,
    /// and the image's own tree is laid out for it - `/opt/keycloak/lib/quarkus` is
    /// `drwxrwxr-x root root`, writable by the owner and by group 0 and by nobody else.
    ///
    /// The consequence surfaced far from the cause. Keycloak's startup runs a Quarkus augmentation
    /// that writes into its runner JAR; with gid 1000 that write is refused, `jdk.nio.zipfs` opens
    /// the JAR as a READ-ONLY zip filesystem, and the first `Files.createDirectory` inside it throws
    /// `ReadOnlyFileSystemException`. The box restart-looped. A field report attributed it to disk
    /// exhaustion; this host reproduced the identical crash with 3.2 GB free, which ruled that out,
    /// and `id` inside the box named the real difference in one line.
    #[test]
    fn a_numeric_user_takes_its_primary_group_from_the_images_passwd() {
        let root = std::env::temp_dir().join(format!("kern-usrnum-{}", std::process::id()));
        let etc = root.join("etc");
        std::fs::create_dir_all(&etc).expect("the fixture rootfs");
        std::fs::write(
            etc.join("passwd"),
            "root:x:0:0:root:/root:/bin/sh
             keycloak:x:1000:0:keycloak user:/opt/keycloak:/sbin/nologin
             odd:x:3000:4000:odd:/odd:/bin/sh
             app:x:2000:2000:app:/app:/bin/sh
",
        )
        .expect("passwd");
        let lower = vec![root.to_string_lossy().into_owned()];

        // THE ROWS BELOW ARE CHOSEN TO DISCRIMINATE, which is not the same as being realistic.
        //
        // Six official images were run against this change and every one answered `0:0` under BOTH
        // the old rule (gid = the user's own number) and the new one, because not one of them
        // declares a `USER` at all: `resolve_image_user` was never even reached. That corpus would
        // have stayed green with the fix INVERTED. It is not a small sample, it is a sample with no
        // discriminating power, which is the same "green by absence" this project keeps finding -
        // this time in the bench rather than in the product.
        //
        // Each row here answers differently under the two rules. Old: 1000, 3000, 4242.
        // New: 0, 4000, 0. Verified first against two built binaries on three built images.
        //
        // 1. gid zero and not the uid: the shape keycloak ships.
        // THE CASE: uid 1000 whose passwd entry says group 0.
        assert_eq!(
            resolve_image_user("1000", &lower),
            Some((1000, 0)),
            "a numeric USER must take the group its own passwd entry declares"
        );
        // 2. gid neither the uid NOR zero: the shape no official image happens to have, and the one
        //    that separates "reads the passwd" from "defaults to 0".
        assert_eq!(
            resolve_image_user("3000", &lower),
            Some((3000, 4000)),
            "the group comes from the passwd entry, not from a constant"
        );
        // And where passwd DOES say gid == uid, the answer is unchanged - so this is not a blanket
        // "always 0", which would break the images that mean what the old code assumed.
        assert_eq!(resolve_image_user("2000", &lower), Some((2000, 2000)));
        assert_eq!(resolve_image_user("0", &lower), Some((0, 0)));

        // AN EXPLICIT GROUP STILL WINS over the passwd entry, in both spellings.
        assert_eq!(resolve_image_user("1000:1000", &lower), Some((1000, 1000)));
        assert_eq!(resolve_image_user("1000:0", &lower), Some((1000, 0)));

        // A uid the image does not list falls back to the ROOT group, which is Docker's documented
        // default, and NOT to the uid.
        assert_eq!(
            resolve_image_user("4242", &lower),
            Some((4242, 0)),
            "an unlisted uid gets the root group, not its own number"
        );
        // Same with no account files at all: a numeric spec still has an answer, unlike a name.
        let bare = std::env::temp_dir().join(format!("kern-usrnum-bare-{}", std::process::id()));
        std::fs::create_dir_all(&bare).expect("the empty rootfs");
        assert_eq!(
            resolve_image_user("1000", &[bare.to_string_lossy().into_owned()]),
            Some((1000, 0))
        );

        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&bare);
    }

    /// The lookup walks an overlay `top:…:base` chain and the TOP-most layer that carries the file wins,
    /// the way the merged rootfs would present it.
    #[test]
    fn top_layer_of_an_overlay_chain_wins() {
        let base = std::env::temp_dir().join(format!("kern-usr-base-{}", std::process::id()));
        let top = std::env::temp_dir().join(format!("kern-usr-top-{}", std::process::id()));
        std::fs::create_dir_all(base.join("etc")).unwrap();
        std::fs::create_dir_all(top.join("etc")).unwrap();
        std::fs::write(base.join("etc/passwd"), "app:x:1000:1000::/:/bin/sh\n").unwrap();
        std::fs::write(top.join("etc/passwd"), "app:x:2000:2000::/:/bin/sh\n").unwrap();
        // The layers TOP first, as `resolve_image` returns them; top's entry (2000) is authoritative.
        let chain = vec![
            top.to_string_lossy().into_owned(),
            base.to_string_lossy().into_owned(),
        ];
        assert_eq!(resolve_image_user("app", &chain), Some((2000, 2000)));

        let _ = std::fs::remove_dir_all(&base);
        let _ = std::fs::remove_dir_all(&top);
    }

    /// A hostile image whose account file is a symlink OUT of the rootfs must NOT resolve against host
    /// paths - `Accounts::Layers` reads pre-pivot on the host, so an unconfined read would follow the
    /// link. Confinement returns `None` (caller keeps box-root), even though the escape target defines the
    /// name.
    #[test]
    fn a_passwd_symlink_escaping_the_rootfs_does_not_resolve() {
        let root = std::env::temp_dir().join(format!("kern-usr-esc-{}", std::process::id()));
        let outside =
            std::env::temp_dir().join(format!("kern-usr-esc-target-{}", std::process::id()));
        std::fs::create_dir_all(root.join("etc")).unwrap();
        // The victim account lives OUTSIDE the rootfs; the image's /etc/passwd is a symlink to it.
        std::fs::write(&outside, "victim:x:1234:1234::/:/bin/sh\n").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("etc/passwd")).unwrap();
        // Unconfined this would return Some((1234, 1234)); confined it must be None.
        assert_eq!(
            resolve_image_user("victim", &[root.to_string_lossy().into_owned()]),
            None
        );

        // An IN-rootfs symlink (a real distro layout) still resolves - its target stays under the layer.
        std::fs::remove_file(root.join("etc/passwd")).unwrap();
        std::fs::write(root.join("etc/passwd.real"), "app:x:777:777::/:/bin/sh\n").unwrap();
        std::os::unix::fs::symlink("passwd.real", root.join("etc/passwd")).unwrap();
        assert_eq!(
            resolve_image_user("app", &[root.to_string_lossy().into_owned()]),
            Some((777, 777))
        );

        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_file(&outside);
    }
}

#[cfg(test)]
mod scope_ceiling_tests {
    use crate::commands::*;

    /// The scope's ceiling is always ABOVE the box's own, and never wraps.
    ///
    /// Equal ceilings would silently undo the reason the box has an inner cgroup at all: the outer one
    /// is reached first, by the supervisor's share, so the box dies of the SCOPE's OOM - which kills
    /// the supervisor too and leaves `kern wait` with nothing to report. That was the measured defect
    /// on all three ARM boards. A `--memory` near `u64::MAX` must saturate, not wrap: wrapping would
    /// hand systemd a tiny `MemoryMax` and OOM every box instantly.
    #[test]
    fn the_scope_ceiling_is_above_the_boxs_own_and_saturates() {
        let head = kern_isolation::SCOPE_SUPERVISOR_HEADROOM;
        assert!(head > 0, "a zero headroom is the equal-ceilings bug");
        for asked in [1, 4096, 64 * 1024 * 1024, 8 * 1024 * 1024 * 1024] {
            assert_eq!(
                scope_memory_max(Some(asked)),
                asked + head,
                "the scope must clear the box's own cap by exactly the headroom"
            );
        }
        assert_eq!(
            scope_memory_max(None),
            SCOPE_MEMORY_MAX_BYTES + head,
            "a box with no --memory takes the default cap, plus the same headroom"
        );
        assert_eq!(
            scope_memory_max(Some(u64::MAX)),
            u64::MAX,
            "an absurd --memory must saturate at the ceiling, never wrap to a tiny one"
        );
        assert!(
            scope_memory_max(Some(u64::MAX - 1)) >= u64::MAX - 1,
            "saturation must never LOWER the ceiling below what was asked"
        );
    }
}

#[cfg(test)]
mod strip_ansi_tests {
    /// `strip_ansi` must remove the whole escape sequence, not just its ESC byte.
    ///
    /// This is the test that was missing, and its absence cost a shipped feature. `kern <verb>
    /// --help` filters the reference by matching on de-coloured lines; the first implementation
    /// called `ui::scrub` and then `replace`d the palette strings, but scrub removes the ESC first,
    /// so `[1m` survived as printable text and every `replace` searched for a sequence that was no
    /// longer present. Nothing matched, the filter fell back to the full 161-line page, and a
    /// terminal user got exactly the wall the feature existed to remove.
    ///
    /// The integration test could not see it: `Command::output()` captures stdout, stdout is then
    /// not a tty, the palette is empty, and with an empty palette the broken code is correct. So the
    /// assertion lives here, on the function, with the colour codes written out.
    #[test]
    fn strip_ansi_removes_whole_sequences_not_just_the_escape_byte() {
        let e = '\u{1b}';
        let cases: [(String, &str); 6] = [
            (format!("{e}[1mOPTIONS for box:{e}[0m"), "OPTIONS for box:"),
            (format!("    {e}[36mbox{e}[0m <name>"), "    box <name>"),
            (format!("{e}[38;5;208mtruecolor{e}[0m"), "truecolor"),
            ("no escapes at all".to_string(), "no escapes at all"),
            (format!("{e}(Bplain"), "plain"),
            ("tab\there".to_string(), "tabhere"),
        ];
        for (input, want) in cases {
            let got = crate::commands::strip_ansi(&input);
            assert_eq!(
                got, want,
                "strip_ansi({input:?}) gave {got:?}; a leftover `[1m` is indistinguishable from \
                 content and makes every match fail"
            );
            assert!(
                !got.contains('['),
                "strip_ansi left a `[` behind in {got:?}: the sequence was cut at the ESC only"
            );
        }
    }
}

#[cfg(test)]
mod ps_exited_tests {
    use crate::commands::*;

    fn dead(name: &str, code: i32, pod: &str) -> registry::ExitedBox {
        registry::ExitedBox {
            restarts: 0,
            oom: false,
            name: name.to_string(),
            pid: 42,
            starttime: 1000,
            code,
            pod: pod.to_string(),
            command: "python app.py".to_string(),
            image: String::new(),
            image_id: String::new(),
            labels: String::new(),
            mounts: String::new(),
            exited_ago: 5,
        }
    }

    /// An exited box renders through the SAME `--format` engine as a live one, in Docker's words:
    /// `.Status` is `Exited (<code>) <when> ago`, `.State` is `exited`, `.ExitCode` the code, and
    /// `.RunningFor` is "how long ago", so `kern ps -a --format` is complete.
    #[test]
    fn exited_box_renders_through_ps_format() {
        let e = dead("web", 7, "stack");
        assert_eq!(
            render_ps_format(
                "{{.Names}} {{.Status}}|{{.State}} {{.ExitCode}} {{.Health}}|{{.Pod}}",
                &e,
                0
            )
            .unwrap(),
            "web Exited (7) 5 seconds ago|exited 7 |stack"
        );
        assert!(render_ps_format("{{.RunningFor}}", &e, 0)
            .unwrap()
            .ends_with(" ago"));
        // No live rootfs/ports on a dead box - they render empty, not a stale value.
        assert_eq!(
            render_ps_format("[{{.Image}}{{.Ports}}]", &e, 0).unwrap(),
            "[]"
        );
    }

    /// `--format 'table ...'` prints Docker's header and aligns as Docker's tabwriter does. The
    /// expected text is Docker Compose 5.3.1's output, MEASURED on the Jetson for these rows.
    #[test]
    fn a_table_template_prints_docker_s_header_and_alignment() {
        let lines = vec![
            render_ps_header("{{.Name}}\t{{.Status}}", true).unwrap(),
            "ev-web\tUp 4 seconds (healthy)".to_string(),
            "fmtp-api-1\tUp 4 seconds".to_string(),
            "fmtp-done-1\tExited (3) 4 seconds ago".to_string(),
        ];
        assert_eq!(
            tabwrite(&lines),
            "NAME          STATUS\nev-web        Up 4 seconds (healthy)\nfmtp-api-1    Up 4 seconds\n\
             fmtp-done-1   Exited (3) 4 seconds ago\n"
        );
        let lines = vec![
            render_ps_header(
                "{{.Label \"app\"}}\t{{.Image}}\t{{.Command}}\t{{.Ports}}\t{{.RunningFor}}",
                true,
            )
            .unwrap(),
            "x\talpine\t\"sleep 60\"\t\tLess than a second ago".to_string(),
        ];
        assert_eq!(
            tabwrite(&lines),
            "app       IMAGE     COMMAND      PORTS     CREATED\n\
             x         alpine    \"sleep 60\"             Less than a second ago\n"
        );
        assert_eq!(
            render_ps_header("{{.ID}}\t{{.Names}}\t{{.Health}}\t{{.ExitCode}}", true).unwrap(),
            "CONTAINER ID\t<no value>\t<no value>\t<no value>"
        );
        assert_eq!(
            render_ps_header("{{.Names}}\t{{.State}}", false).unwrap(),
            "NAMES\tSTATE"
        );
    }

    /// go-units' `HumanDuration`, at each of its boundaries.
    #[test]
    fn human_duration_answers_as_go_units() {
        for (secs, want) in [
            (0, "Less than a second"),
            (1, "1 second"),
            (59, "59 seconds"),
            (60, "About a minute"),
            (119, "About a minute"),
            (120, "2 minutes"),
            (3599, "59 minutes"),
            (3600, "About an hour"),
            (5399, "About an hour"),
            (5400, "2 hours"),
            (47 * 3600, "47 hours"),
            (48 * 3600, "2 days"),
            (14 * 86400, "2 weeks"),
            (60 * 86400, "2 months"),
            (730 * 86400, "2 years"),
        ] {
            assert_eq!(human_duration(secs), want, "{secs}");
        }
    }

    /// `NetworkSettings.Ports` is the ONE document here whose shape is dictated from outside, so
    /// what it is pinned against is the measured reference shape rather than a convenient one. The
    /// three details that a from-memory implementation gets wrong: the key is the port INSIDE the
    /// box with its protocol, the value is an ARRAY, and `HostPort` is a STRING.
    #[test]
    fn network_ports_json_matches_the_measured_docker_shape() {
        use crate::commands::inspect::network_ports_json;
        assert_eq!(
            network_ports_json("0.0.0.0:18080->80"),
            r#"{"80/tcp":[{"HostIp":"0.0.0.0","HostPort":"18080"}]}"#
        );
        // A bare published port defaults to 0.0.0.0, and an explicit proto is carried into the key.
        assert_eq!(
            network_ports_json("18080->80/udp"),
            r#"{"80/udp":[{"HostIp":"0.0.0.0","HostPort":"18080"}]}"#
        );
        // TWO PUBLICATIONS OF ONE CONTAINER PORT SHARE A KEY. Appended as two keys instead, the
        // second would silently replace the first in every JSON parser that read the document.
        assert_eq!(
            network_ports_json("127.0.0.1:18080->80, 192.168.1.5:18081->80"),
            r#"{"80/tcp":[{"HostIp":"127.0.0.1","HostPort":"18080"},{"HostIp":"192.168.1.5","HostPort":"18081"}]}"#
        );
        // Two different ports stay two keys.
        assert_eq!(
            network_ports_json("0.0.0.0:18080->80, 0.0.0.0:18443->443"),
            r#"{"80/tcp":[{"HostIp":"0.0.0.0","HostPort":"18080"}],"443/tcp":[{"HostIp":"0.0.0.0","HostPort":"18443"}]}"#
        );
        // A box with no published ports is an empty OBJECT: a caller iterating it gets an empty
        // loop, where `null` would be a type error halfway through a script.
        assert_eq!(network_ports_json(""), "{}");
        // A mapping that does not parse is SKIPPED, never guessed at: an invented port number sends
        // a caller to the wrong address, which is what this field exists to prevent.
        assert_eq!(network_ports_json("garbage, 0.0.0.0:x->80"), "{}");
        assert_eq!(
            network_ports_json("garbage, 0.0.0.0:18080->80"),
            r#"{"80/tcp":[{"HostIp":"0.0.0.0","HostPort":"18080"}]}"#
        );
    }

    /// AN IMAGE'S LABELS WENT IN AND NEVER CAME OUT EITHER, which is the same defect one surface
    /// later. `kern image inspect` parsed `config.Labels` out of the `.image` sidecar and emitted it
    /// in neither rendering, so a consumer asking kern where an image came from - its
    /// `org.opencontainers.image.source`, its version, its licence - was told it carries none.
    ///
    /// The rendering is SHARED with the box path rather than written twice, so the bare-key rule has
    /// one reader and not three: the comment on `label_pairs` records that two readers disagreeing
    /// about exactly one input has already cost this repository a defect.
    #[test]
    fn an_images_label_segments_render_as_dockers_object() {
        use crate::commands::inspect::labels_object;
        let of = |v: &[&str]| labels_object(v.iter().map(|s| (*s).to_string()));
        assert_eq!(of(&[]), "{}", "no labels is an empty object, never null");
        assert_eq!(
            of(&["org.opencontainers.image.version=1.2.3"]),
            r#"{"org.opencontainers.image.version":"1.2.3"}"#
        );
        // A BARE KEY is a label with an empty value, the same rule the box path follows, and an
        // image really can carry one: `LABEL bare` in a Dockerfile produces exactly this.
        assert_eq!(of(&["bare="]), r#"{"bare":""}"#);
        assert_eq!(of(&["bare"]), r#"{"bare":""}"#);
        // A VALUE CONTAINING `=` splits on the FIRST one only, or `withequals=a=b=c` loses its tail.
        assert_eq!(of(&["withequals=a=b=c"]), r#"{"withequals":"a=b=c"}"#);
        // Quotes and backslashes are escaped, not emitted raw into the document.
        assert_eq!(of(&[r#"a=x"y"#]), r#"{"a":"x\"y"}"#);
        // An empty segment has no key and is dropped rather than becoming `"":""`.
        assert_eq!(of(&["", "a=1"]), r#"{"a":"1"}"#);
        assert_eq!(
            of(&["a=1", "b=2"]),
            r#"{"a":"1","b":"2"}"#,
            "order follows the image's own list"
        );
    }

    /// THE HEALTHCHECK WAS IN THE HUMAN OUTPUT AND NOT IN THE JSON, so the two renderings of one
    /// image disagreed about what kern knows. A script reading `.Config.Healthcheck` got nothing from
    /// an image whose check kern had parsed, stored and was printing two lines away.
    ///
    /// The durations are already nanoseconds in kern's own record, which is the unit Docker's
    /// document uses, so this is a rename and there is no factor to get wrong - asserted against the
    /// numbers a `HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3` produces.
    #[test]
    fn the_healthcheck_renders_in_dockers_shape_or_null() {
        use crate::commands::inspect::healthcheck_json;
        assert_eq!(
            healthcheck_json(None),
            "null",
            "an image with no check says so, rather than an empty object that reads as a check"
        );
        let full = kern_oci::ImageHealthcheck {
            test: vec!["CMD-SHELL".into(), "wget -q -O- http://localhost/".into()],
            interval_ns: Some(30_000_000_000),
            timeout_ns: Some(3_000_000_000),
            start_period_ns: Some(5_000_000_000),
            start_interval_ns: None,
            retries: Some(3),
        };
        assert_eq!(
            healthcheck_json(Some(&full)),
            r#"{"Test":["CMD-SHELL","wget -q -O- http://localhost/"],"Interval":30000000000,"Timeout":3000000000,"StartPeriod":5000000000,"Retries":3}"#
        );
        // AN ABSENT FIELD IS OMITTED, never zero: `"Interval":0` reads as "probe continuously" to a
        // consumer that trusts the number, and this file's rule is that a plausible answer is worse
        // than none.
        let bare = kern_oci::ImageHealthcheck {
            test: vec!["NONE".into()],
            interval_ns: None,
            timeout_ns: None,
            start_period_ns: None,
            start_interval_ns: None,
            retries: None,
        };
        assert_eq!(healthcheck_json(Some(&bare)), r#"{"Test":["NONE"]}"#);
        // Docker 25+'s `StartInterval` is carried too: missing it is a 60x delay on an image that
        // ships `Interval 300s, StartInterval 5s`, which is why kern parses it at all.
        let si = kern_oci::ImageHealthcheck {
            test: vec!["CMD".into(), "true".into()],
            interval_ns: Some(300_000_000_000),
            timeout_ns: None,
            start_period_ns: None,
            start_interval_ns: Some(5_000_000_000),
            retries: None,
        };
        assert_eq!(
            healthcheck_json(Some(&si)),
            r#"{"Test":["CMD","true"],"Interval":300000000000,"StartInterval":5000000000}"#
        );
    }

    /// Labels went IN and never came out: the box carried them, `--filter label=` matched them, and
    /// no surface printed them. These pin the two readers against the filter's own splitting rule.
    #[test]
    fn labels_are_readable_back_out() {
        use crate::commands::inspect::{label_value, labels_json};
        assert_eq!(labels_json(""), "{}");
        assert_eq!(labels_json("app=web"), r#"{"app":"web"}"#);
        assert_eq!(
            labels_json("app=web,tier=front"),
            r#"{"app":"web","tier":"front"}"#
        );
        // A label whose VALUE is empty is a real label and keeps its key.
        assert_eq!(labels_json("app="), r#"{"app":""}"#);
        // A bare key IS a label with an empty value, measured on the reference implementation.
        assert_eq!(labels_json("app=web,junk"), r#"{"app":"web","junk":""}"#);
        // A value containing the separator survives the round trip through JSON quoting.
        assert_eq!(labels_json(r#"a=x"y"#), r#"{"a":"x\"y"}"#);
        // ABSENT and EMPTY are different facts, and only the Option can tell them apart.
        assert_eq!(label_value("app=web", "app").as_deref(), Some("web"));
        assert_eq!(label_value("app=", "app").as_deref(), Some(""));
        assert_eq!(label_value("app=web", "nope"), None);
        // A bare key must not be satisfied by a prefix of another: `app` is not `apple`.
        assert_eq!(label_value("apple=1", "app"), None);
        // A BARE KEY READS AS AN EMPTY VALUE, which is what the filter must agree with: the
        // document says `{"noequals":""}`, so `label=noequals=` has to match it. It did not, and
        // both reference implementations do.
        assert_eq!(label_value("noequals", "noequals").as_deref(), Some(""));
    }

    /// THE LABEL GRAMMAR, round-tripped, with the case that was a defect on 0.9.35 first.
    ///
    /// A label whose VALUE contains the separator was stored with a bare join and read back as two
    /// labels. Measured against the reference implementations, which agree with each other:
    /// `--label 'a=b,c=d'` is ONE label, `{"a":"b,c=d"}`. kern answered `{"a":"b","c":"d"}`, and
    /// the filter was wrong in BOTH directions, which is the half that an operator acts on.
    #[test]
    fn label_round_trip_survives_the_separator() {
        use crate::commands::inspect::{label_pairs, labels_json};
        use crate::registry::{decode_labels, encode_labels};
        let enc =
            |v: &[&str]| encode_labels(&v.iter().map(|s| (*s).to_string()).collect::<Vec<_>>());

        // THE DEFECT: one label, one pair, value intact.
        let one = enc(&["a=b,c=d"]);
        assert_eq!(decode_labels(&one), vec!["a=b,c=d".to_string()]);
        assert_eq!(labels_json(&one), r#"{"a":"b,c=d"}"#);
        // And the NEGATIVE that the old code got wrong: `c=d` is not a label this box carries.
        assert_eq!(label_pairs(&one).len(), 1);
        assert_eq!(label_pairs(&one)[0].0, "a");

        // Two real labels still decode as two.
        let two = enc(&["a=b", "c=d"]);
        assert_eq!(
            decode_labels(&two),
            vec!["a=b".to_string(), "c=d".to_string()]
        );
        assert_eq!(labels_json(&two), r#"{"a":"b","c":"d"}"#);

        // A backslash is escaped too, or it would swallow the next separator.
        let bs = enc(&[r"a=b", "c=d"]);
        assert_eq!(
            decode_labels(&bs),
            vec![r"a=b".to_string(), "c=d".to_string()]
        );

        // Newlines: the registry record is line-delimited, so a raw one would corrupt it.
        let nl = enc(&["a=one
two"]);
        assert!(
            !nl.contains('\n'),
            "an encoded label must not carry a raw newline"
        );
        assert_eq!(
            decode_labels(&nl),
            vec!["a=one
two"
            .to_string()]
        );

        // A BARE KEY is a real label with an empty value, measured on the reference
        // (`{"noequals":""}`); it must not be dropped as corruption.
        assert_eq!(labels_json(&enc(&["noequals"])), r#"{"noequals":""}"#);
        // Only the FIRST `=` splits: `k=v=w` is one key and the value `v=w`.
        assert_eq!(labels_json(&enc(&["k=v=w"])), r#"{"k":"v=w"}"#);
        // An empty field is NO labels, not one empty label.
        assert_eq!(decode_labels(""), Vec::<String>::new());
        assert_eq!(labels_json(""), "{}");
    }

    /// `{{.Label "k"}}` is the only `ps --format` token that takes an argument, and the only one
    /// that is deliberately permissive about a miss: an absent key prints empty (Docker's
    /// behaviour, and the token is meant to be paired with `--filter label=`), while a malformed
    /// token is still an error because that is a typo and not an absent label.
    #[test]
    fn ps_format_renders_labels() {
        // A stub row rather than a full `registry::Instance`: the unit under test is the RENDERER,
        // and a literal with thirty unrelated fields would say that the label handling depends on
        // them.
        struct Row(&'static str);
        impl PsRow for Row {
            fn ps_name(&self) -> &str {
                "web"
            }
            fn ps_pid(&self) -> Option<i32> {
                Some(100)
            }
            fn ps_image(&self) -> String {
                String::new()
            }
            fn ps_command(&self) -> String {
                String::new()
            }
            fn ps_ports(&self) -> &str {
                ""
            }
            fn ps_pod(&self) -> &str {
                ""
            }
            fn ps_running_for(&self, _now: u64) -> String {
                String::new()
            }
            fn ps_state(&self) -> String {
                String::new()
            }
            fn ps_status(&self, _now: u64) -> String {
                String::new()
            }
            fn ps_health(&self) -> String {
                String::new()
            }
            fn ps_exit_code(&self) -> i32 {
                0
            }
            fn ps_labels(&self) -> &str {
                self.0
            }
        }
        let b = Row("app=web,tier=front,blank=");
        assert_eq!(
            render_ps_format(r#"{{.Label "app"}}"#, &b, 0).unwrap(),
            "web"
        );
        assert_eq!(
            render_ps_format(r#"[{{.Label "blank"}}]"#, &b, 0).unwrap(),
            "[]"
        );
        assert_eq!(
            render_ps_format(r#"[{{.Label "nope"}}]"#, &b, 0).unwrap(),
            "[]"
        );
        assert_eq!(
            render_ps_format("{{.Labels}}", &b, 0).unwrap(),
            "app=web,tier=front,blank="
        );
        // A missing quote is a typo in the template, not an absent label.
        assert!(render_ps_format("{{.Label app}}", &b, 0).is_err());
        assert!(render_ps_format(r#"{{.Label ""}}"#, &b, 0).is_err());
        // An exited box kept no labels, so the token renders empty rather than erroring: the row
        // still prints, which is what `ps -a --format` is for.
        let e = dead("web", 0, "stack");
        assert_eq!(
            render_ps_format(r#"[{{.Label "app"}}]"#, &e, 0).unwrap(),
            "[]"
        );
    }

    /// The exited filter mirrors `ps_matches`: `status=exited|dead` accept it, `status=running`
    /// rejects it, `name` is a substring, `pod` is exact, and `label=` (not retained) matches nothing.
    #[test]
    fn exited_matches_honours_the_filter_keys() {
        let e = dead("mystack-db", 1, "mystack");
        assert!(exited_matches(&e, &[("status".into(), "exited".into())]));
        // kern has no `dead` state, so `status=dead` matches nothing (like `created`/`running`).
        assert!(!exited_matches(&e, &[("status".into(), "dead".into())]));
        assert!(!exited_matches(&e, &[("status".into(), "running".into())]));
        assert!(exited_matches(&e, &[("pod".into(), "mystack".into())]));
        assert!(!exited_matches(&e, &[("pod".into(), "mystac".into())]));
        assert!(exited_matches(&e, &[("name".into(), "db".into())]));
        assert!(exited_matches(&e, &[("id".into(), "42".into())]));
        assert!(!exited_matches(&e, &[("label".into(), "k=v".into())]));
        let mut labelled = dead("tc-1", 0, "");
        labelled.labels = "org.testcontainers.session-id=s42,a=b".into();
        assert!(exited_matches(
            &labelled,
            &[("label".into(), "org.testcontainers.session-id=s42".into())]
        ));
        assert!(exited_matches(&labelled, &[("label".into(), "a".into())]));
        assert!(!exited_matches(
            &labelled,
            &[("label".into(), "a=c".into())]
        ));
        // AND semantics: one non-matching clause fails the whole filter.
        assert!(!exited_matches(
            &e,
            &[
                ("pod".into(), "mystack".into()),
                ("name".into(), "web".into())
            ]
        ));
    }
}

#[cfg(test)]
mod seccomp_resolution_tests {
    use crate::commands::{resolve_seccomp_mode, SecurityProfile};
    use crate::error::Error;
    use kern_isolation::SeccompFilter;
    use std::ffi::OsStr;

    fn ok(env: Option<&OsStr>, p: Option<SecurityProfile>) -> SeccompFilter {
        resolve_seccomp_mode(env, p).expect("resolve should succeed")
    }

    #[test]
    fn explicit_env_wins_then_profile_then_default_no_env_mutation() {
        // No env, no profile: the shipped default is the ALLOWLIST (deny-by-default). Pinned to the
        // concrete variant, not `SeccompFilter::default()`, so an accidental flip of the default is
        // caught here instead of passing tautologically.
        assert_eq!(ok(None, None), SeccompFilter::Allowlist);
        // Profile untrusted, no env: allowlist.
        assert_eq!(
            ok(None, Some(SecurityProfile::Untrusted)),
            SeccompFilter::Allowlist
        );
        // Explicit env WINS over the profile, even to weaken it (the documented precedence).
        assert_eq!(
            ok(
                Some(OsStr::new("denylist")),
                Some(SecurityProfile::Untrusted)
            ),
            SeccompFilter::Denylist
        );
        // Explicit `allowlist-audit` (LESS strict than the profile's allowlist: it logs-and-runs) also
        // wins - "explicit wins" is unconditional, by design.
        assert_eq!(
            ok(
                Some(OsStr::new("allowlist-audit")),
                Some(SecurityProfile::Untrusted)
            ),
            SeccompFilter::AllowlistAudit
        );
        assert_eq!(
            ok(Some(OsStr::new("allowlist")), None),
            SeccompFilter::Allowlist
        );
        // Exported-but-blank counts as unset, so it falls through to the profile.
        assert_eq!(
            ok(Some(OsStr::new("")), Some(SecurityProfile::Untrusted)),
            SeccompFilter::Allowlist
        );
    }

    #[test]
    fn a_malformed_explicit_value_fails_loud_it_does_not_downgrade_the_profile() {
        // A SET-but-unrecognised `KERN_SECCOMP` is a usage error, NOT a silent fall to the default that
        // would downgrade a `--security-profile untrusted` box from allowlist to denylist while it still
        // advertises `untrusted`. With and without the profile, the outcome is an error naming the var.
        for p in [None, Some(SecurityProfile::Untrusted)] {
            let err = resolve_seccomp_mode(Some(OsStr::new("allowlist-audi")), p).unwrap_err();
            assert!(
                matches!(&err, Error::Usage(m) if m.contains("KERN_SECCOMP")),
                "a typo'd KERN_SECCOMP must be a usage error naming the var, got {err:?}"
            );
        }
        assert!(resolve_seccomp_mode(Some(OsStr::new("bogus")), None).is_err());
    }

    #[test]
    fn a_non_utf8_value_fails_loud_it_does_not_silently_default() {
        // A non-UTF-8 `KERN_SECCOMP` cannot be a valid token, so it must be a usage error, NOT a silent
        // fall to the default that (under `--security-profile untrusted`) would downgrade the box while
        // it still advertises `untrusted`. `to_str()` returns None for invalid UTF-8, and the fail-loud
        // branch catches it exactly like a typo'd ASCII value - same class, verified here.
        use std::os::unix::ffi::OsStrExt;
        let bad = OsStr::from_bytes(b"\xff\xfe\x00nope"); // invalid UTF-8, non-empty
        for p in [None, Some(SecurityProfile::Untrusted)] {
            let err = resolve_seccomp_mode(Some(bad), p).unwrap_err();
            assert!(
                matches!(&err, Error::Usage(m) if m.contains("KERN_SECCOMP")),
                "a non-UTF-8 KERN_SECCOMP must be a usage error, got {err:?}"
            );
        }
    }
}

#[cfg(test)]
mod limit_policy_tests {
    use crate::commands::resolve_limit_policy;
    use crate::error::Error;

    #[test]
    fn require_and_allow_resolve_from_flag_or_env_and_conflict_on_resolved_values() {
        // Neither: best-effort, no conflict.
        assert_eq!(
            resolve_limit_policy(false, false, false, false).ok(),
            Some((false, false))
        );
        // require via flag; via env; both - all resolve to (true, false).
        assert_eq!(
            resolve_limit_policy(true, false, false, false).ok(),
            Some((true, false))
        );
        assert_eq!(
            resolve_limit_policy(false, true, false, false).ok(),
            Some((true, false))
        );
        assert_eq!(
            resolve_limit_policy(true, true, false, false).ok(),
            Some((true, false))
        );
        // allow via flag; via env.
        assert_eq!(
            resolve_limit_policy(false, false, true, false).ok(),
            Some((false, true))
        );
        assert_eq!(
            resolve_limit_policy(false, false, false, true).ok(),
            Some((false, true))
        );

        // The four contradictory combinations a flag-only parse check would MISS: flag+flag,
        // flag(require)+env(allow), env(require)+flag(allow), env+env. Every one must be rejected.
        for (rf, re, af, ae) in [
            (true, false, true, false),
            (true, false, false, true),
            (false, true, true, false),
            (false, true, false, true),
        ] {
            let err = resolve_limit_policy(rf, re, af, ae).unwrap_err();
            assert!(
                matches!(&err, Error::Usage(m)
                    if m.contains("mutually exclusive") && m.contains("KERN_")),
                "combination ({rf},{re},{af},{ae}) must be a usage error naming the env vars, got {err:?}"
            );
        }
    }
}

#[cfg(test)]
mod scope_ready_fd_tests {
    use crate::commands::ready_fd_to_signal;
    use std::ffi::OsStr;

    #[test]
    fn honours_a_real_fd_only_as_the_genuine_scope_reexec() {
        // A legitimate scope re-exec: KERN_SCOPE set + a real non-std fd.
        assert_eq!(ready_fd_to_signal(true, Some(OsStr::new("7"))), Some(7));
        assert_eq!(ready_fd_to_signal(true, Some(OsStr::new("  9 "))), Some(9));
        // trimmed
    }

    #[test]
    fn refuses_the_marker_without_the_scope_reexec() {
        // KERN_SCOPE NOT set: a `KERN_SCOPE_READY_FD` planted in the environment by any caller is
        // ignored, so kern never writes to / closes an fd on an env var's say-so alone.
        assert_eq!(ready_fd_to_signal(false, Some(OsStr::new("7"))), None);
        assert_eq!(ready_fd_to_signal(false, Some(OsStr::new("1"))), None);
        assert_eq!(ready_fd_to_signal(false, None), None);
    }

    #[test]
    fn never_touches_the_std_streams_or_a_malformed_value() {
        // fds 0/1/2 (stdin/stdout/stderr) are refused even under a genuine re-exec: writing a stray byte
        // to or closing kern's own std streams would corrupt its output. Malformed / out-of-range values
        // are refused too, never defaulting to some fd.
        for bad in [
            "0",
            "1",
            "2",
            "-1",
            "abc",
            "",
            "  ",
            "99999999999999999999",
            "7x",
            "0x7",
        ] {
            assert_eq!(
                ready_fd_to_signal(true, Some(OsStr::new(bad))),
                None,
                "value {bad:?} must not resolve to a signalable fd"
            );
        }
        // non-UTF-8 value: refused, not a panic.
        use std::os::unix::ffi::OsStrExt;
        assert_eq!(
            ready_fd_to_signal(true, Some(OsStr::from_bytes(b"\xff\x37"))),
            None
        );
        assert_eq!(ready_fd_to_signal(true, None), None);
    }
}

#[cfg(test)]
mod uncapped_notice_tests {
    /// The uncapped-host notice fires exactly ONCE per host, and keeps firing when it cannot record
    /// that it fired.
    ///
    /// A `Once` is per PROCESS and every box is a new process, so the per-process guard alone put
    /// this line on every single box start. That noise is why the warning was gated on an explicit
    /// `--memory` instead, which in turn left a DEFAULT box on a non-delegating host running with
    /// unbounded RAM in silence. The marker is what lets the notice be both quiet and honest.
    #[test]
    fn the_uncapped_host_notice_is_claimed_once() {
        let dir = std::env::temp_dir().join(format!("kern-notice-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("nested").join("uncapped-notice");

        // First call creates the parent chain and claims it; every later call declines.
        assert!(
            crate::commands::claim_notice_at(&path),
            "the first call did not claim the notice, so a host would never be told"
        );
        assert!(
            path.exists(),
            "the marker was not written, so the claim cannot be remembered across processes"
        );
        for i in 0..5 {
            assert!(
                !crate::commands::claim_notice_at(&path),
                "call {} claimed the notice again: the line would repeat on every box start",
                i + 2
            );
        }

        // Unwritable location: fail LOUD. An unbounded box is worth a repeated line more than it is
        // worth silence, so a path that can never be created must keep returning true.
        let refused = std::path::Path::new("/proc/self/cannot-create-here/marker");
        assert!(
            crate::commands::claim_notice_at(refused) && crate::commands::claim_notice_at(refused),
            "an unwritable marker silenced the notice instead of repeating it"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod ps_format_tests {
    use crate::commands::push_unescaped;

    #[test]
    fn unescape_t_n_and_keep_others() {
        let mut o = String::new();
        push_unescaped(&mut o, "a\\tb\\nc");
        assert_eq!(o, "a\tb\nc");
        let mut o = String::new();
        push_unescaped(&mut o, "plain text");
        assert_eq!(o, "plain text");
        let mut o = String::new();
        push_unescaped(&mut o, "trailing\\");
        assert_eq!(o, "trailing\\");
        let mut o = String::new();
        push_unescaped(&mut o, "\\x kept");
        assert_eq!(o, "\\x kept");
    }
}

#[cfg(test)]
mod image_size_is_memoised {
    use crate::commands::{dir_size, dir_size_cached};

    /// `kern images` walked every byte of the cache on every call: 43 ms on a 2.6 GB cache of 53
    /// images, for a number that cannot have changed, since an extracted image is immutable once its
    /// `.ok` sentinel is written. Memoised against that sentinel's mtime it is 2.2 ms.
    ///
    /// The test asserts the two things that make the cache safe rather than merely fast: it returns
    /// the SAME value as the walk, and a changed stamp makes it recompute instead of serving a stale
    /// total. A cache that is only checked for speed is how a wrong size ships.
    /// busybox is one binary under ~400 names: `kern images` said 394.6M for what `du` measures at
    /// 4.4M. A hardlinked file is counted once, a second FILE of the same size still counts, and a
    /// sidecar from before the fix (no `h1` marker) is recomputed rather than believed.
    #[test]
    fn a_hardlinked_file_is_counted_once_and_an_old_sidecar_is_recomputed() {
        let root = std::env::temp_dir().join(format!("kern-hl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dir = root.join("img");
        std::fs::create_dir_all(dir.join("bin")).expect("mkdir");
        std::fs::write(dir.join("bin/busybox"), vec![0u8; 1000]).expect("write");
        for n in ["sh", "ls", "cat"] {
            std::fs::hard_link(dir.join("bin/busybox"), dir.join("bin").join(n)).expect("link");
        }
        std::fs::write(dir.join("other"), vec![0u8; 1000]).expect("write");
        assert_eq!(
            dir_size(&dir),
            2000,
            "four names of one file are one file, plus another"
        );

        let stamp = root.join("img.ok");
        std::fs::write(&stamp, b"ref").expect("stamp");
        let secs = std::fs::metadata(&stamp)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_secs());
        std::fs::write(root.join("img.size"), format!("{secs} 3 5000\n")).expect("old sidecar");
        assert_eq!(
            dir_size_cached(&dir, &stamp),
            2000,
            "the pre-fix total is not believed"
        );
        assert_eq!(
            dir_size_cached(&dir, &stamp),
            2000,
            "and the rewritten one is"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn memoised_size_matches_the_walk_and_reacts_to_a_new_stamp() {
        let root = std::env::temp_dir().join(format!("kern-sz-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dir = root.join("img");
        std::fs::create_dir_all(dir.join("sub")).expect("mkdir");
        std::fs::write(dir.join("a"), vec![0u8; 1000]).expect("write");
        std::fs::write(dir.join("sub/b"), vec![0u8; 2000]).expect("write");
        let stamp = root.join("img.ok");
        std::fs::write(&stamp, b"ref").expect("stamp");

        let walked = dir_size(&dir);
        assert_eq!(walked, 3000, "the walk itself must be right first");
        assert_eq!(
            dir_size_cached(&dir, &stamp),
            walked,
            "cold read matches the walk"
        );
        assert_eq!(
            dir_size_cached(&dir, &stamp),
            walked,
            "warm read matches too"
        );

        // Grow the tree WITHOUT touching the stamp file: the cache is entitled to keep serving the old
        // total. This is the INVARIANT the function documents - nothing writes into an image
        // directory after its sentinel exists - and the test pins it rather than pretending the cache
        // can detect a change it is not keyed on.
        std::fs::write(dir.join("c"), vec![0u8; 500]).expect("write");
        assert_eq!(
            dir_size_cached(&dir, &stamp),
            walked,
            "same stamp, same answer: the cache is keyed on the stamp, not on a guess"
        );

        // A sentinel rewritten to a DIFFERENT LENGTH inside the same second must still invalidate:
        // mtime alone left `kern rmi x && kern pull x` able to serve the old image's size.
        std::fs::write(&stamp, b"a-longer-reference").expect("restamp same second");
        assert_eq!(
            dir_size_cached(&dir, &stamp),
            3500,
            "a sentinel of a different size must force a recompute even within one second"
        );

        // Rewrite the stamp, as a re-pull does, and the size must be recomputed.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        std::fs::write(&stamp, b"ref2").expect("restamp");
        assert_eq!(
            dir_size_cached(&dir, &stamp),
            3500,
            "a new stamp must force a recompute"
        );

        let _ = crate::commands::remove_tree_forced(&root);
    }
}

#[cfg(test)]
mod gc_clears_read_only_image_dirs {
    use crate::commands::remove_tree_forced;

    /// An extracted OCI image ships read-only directories with their original modes, and unlinking a
    /// child needs WRITE on its parent, so `std::fs::remove_dir_all` stops at the first one with
    /// EACCES. `rm -rf` leaves the tree too, but reports it and exits 1. That is why `kern gc --images` had never cleared
    /// a cache containing alpine (whose `/proc` is `r-xr-xr-x`): 62 such directories sat in the one on
    /// this machine. Asserted BOTH ways, so the test cannot pass for the wrong reason if the fix is
    /// reverted: the standard call must FAIL on this fixture first.
    #[test]
    fn forced_removal_deletes_what_remove_dir_all_cannot() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("kern-rtf-{}", std::process::id()));
        let _ = crate::commands::remove_tree_forced(&root);
        let ro = root.join("img/proc");
        std::fs::create_dir_all(&ro).expect("mkdir");
        std::fs::write(ro.join("kmsg"), b"x").expect("write");
        std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o555)).expect("chmod");

        if crate::commands::tests::permission_bits_block_unlink() {
            assert!(
                std::fs::remove_dir_all(root.join("img")).is_err(),
                "remove_dir_all unexpectedly succeeded - the fixture no longer reproduces the bug"
            );
        } else {
            // The forced removal below is still exercised; only the control that the PLAIN call
            // fails first is unavailable, because root's `CAP_DAC_OVERRIDE` walks straight through a
            // `0o555` directory. Said out loud: a run that quietly dropped half a test would be worse
            // than the failure this replaces.
            eprintln!(
                "SKIP(partial): running as root, so a 0o555 directory does not block the unlink and \
                 the positive control cannot be armed; the forced removal is still asserted"
            );
        }

        remove_tree_forced(&root).expect("forced removal");
        assert!(!root.exists(), "the tree must be gone");
    }
}

#[cfg(test)]
mod logs_tail_tests {
    use crate::commands::tail_lines;

    #[test]
    fn tail_lines_counts_and_boundaries() {
        assert_eq!(tail_lines(b"a\nb\nc\n", 2), b"b\nc\n");
        assert_eq!(tail_lines(b"a\nb\nc\n", 1), b"c\n");
        assert_eq!(tail_lines(b"a\nb\nc", 2), b"b\nc"); // no trailing newline
        assert_eq!(tail_lines(b"a\nb\nc\n", 5), b"a\nb\nc\n"); // fewer lines than n
        assert_eq!(tail_lines(b"only\n", 3), b"only\n");
    }

    #[test]
    fn tail_lines_edge_cases() {
        assert_eq!(tail_lines(b"", 3), b"");
        assert_eq!(tail_lines(b"a\nb\n", 0), b"");
        assert_eq!(tail_lines(b"no newline", 1), b"no newline");
        assert_eq!(tail_lines(b"x\n", 1), b"x\n");
    }

    // The bounded backward-seek reader must return exactly what `tail_lines` would over the whole
    // file, including across multiple 8 KiB chunks, without a trailing newline, and on an empty file.
    #[test]
    fn tail_file_matches_tail_lines() {
        use crate::commands::tail_file;
        let path = std::env::temp_dir().join(format!("kern-tailfile-{}", std::process::id()));
        let check = |content: &[u8], n: usize| {
            std::fs::write(&path, content).unwrap();
            let mut f = std::fs::File::open(&path).unwrap();
            assert_eq!(
                tail_file(&mut f, n).unwrap(),
                tail_lines(content, n),
                "len={} n={n}",
                content.len()
            );
        };
        // Multi-chunk (> 8192 B) so the backward loop runs several iterations, trailing newline.
        let mut big = Vec::new();
        for i in 0..5000 {
            big.extend_from_slice(format!("line {i}\n").as_bytes());
        }
        for &n in &[0usize, 1, 3, 50, 5000, 9999, usize::MAX] {
            check(&big, n);
        }
        // Multi-chunk WITHOUT a trailing newline (the `> n` trailing-nl edge across chunk seams).
        let mut big_no_nl = big.clone();
        assert_eq!(big_no_nl.pop(), Some(b'\n'));
        for &n in &[1usize, 3, 5000, usize::MAX] {
            check(&big_no_nl, n);
        }
        check(
            &{
                let mut e = vec![b'x'; 8191];
                e.push(b'\n');
                e
            },
            1,
        ); // exactly one CHUNK (8192 B): last backward read lands on pos == 0
        check(b"\n\n\n", 2); // only newlines
        check(b"\n\n\n", usize::MAX);
        check(b"alpha\nbeta\ngamma", 2); // single chunk, no trailing nl
        check(b"", 3); // empty
        check(b"solo", 1); // one line, no newline
        let _ = std::fs::remove_file(&path);
    }
}

#[cfg(test)]
mod commit_tests {
    use crate::commands::*;

    #[test]
    fn unescape_mountinfo_decodes_octal_and_leaves_plain_paths() {
        // Plain paths (the common case) pass through untouched.
        assert_eq!(unescape_mountinfo("/proc"), "/proc");
        assert_eq!(unescape_mountinfo("/mnt/vol"), "/mnt/vol");
        assert_eq!(unescape_mountinfo("/"), "/");
        // mountinfo octal-escapes space (\040), tab (\011), newline (\012), backslash (\134).
        assert_eq!(unescape_mountinfo("/mnt/my\\040vol"), "/mnt/my vol");
        assert_eq!(unescape_mountinfo("/a\\134b"), "/a\\b");
        // A lone backslash not starting a 3-octal escape is preserved verbatim (never panics).
        assert_eq!(unescape_mountinfo("/a\\b"), "/a\\b");
        assert_eq!(unescape_mountinfo("/end\\"), "/end\\");
    }
}

#[cfg(test)]
mod net_resource_tests {
    use super::layered::resolve_image_user;
    use crate::commands::*;

    fn inst(name: &str, pid: i32, pod: &str) -> registry::Instance {
        registry::Instance {
            auto_remove: false,
            name: name.to_string(),
            pid,
            pid1_recorded: 0,
            rootfs: String::new(),
            command: String::new(),
            started: 0,
            starttime: 0,
            pid1_starttime: 0,
            ports: String::new(),
            volumes: String::new(),
            mounts: String::new(),
            pod: pod.to_string(),
            workdir: String::new(),
            run_as: None,
            extra_gids: Vec::new(),
            egress: String::new(),
            bridges: String::new(),
            log_driver: String::new(),
            landlock_rw: String::new(),
            memory_max: None,
            pids_max: None,
            labels: String::new(),
            stop_signal: 0,
            stop_grace: 0,
            def_hash: String::new(),
            cap_drop_all: false,
            cap_drops: String::new(),
            cap_adds: String::new(),
            seccomp_mode: kern_isolation::SeccompFilter::Denylist,
            no_new_privs: true,
            keep_groups: false,
            image: String::new(),
            image_id: String::new(),
            gpus: String::new(),
            timeout_s: 0,
            apparmor: String::new(),
            cap_recorded: true,
            aa_recorded: true,
            seccomp_recorded: true,
            posture_corrupt: false,
            cgroup: String::new(),
            cgroup_id: None,
            orphaned: false,
        }
    }

    #[test]
    fn ref_matches_name_pid_and_pod_with_name_winning() {
        let web = inst("web", 100, "myapp");
        let db = inst("db", 101, "myapp");
        let live: std::collections::HashSet<String> =
            ["web", "db"].into_iter().map(String::from).collect();
        // by exact NAME
        assert!(ref_matches(&web, "web", &live));
        assert!(!ref_matches(&db, "web", &live));
        // by POD name - selects every member of the pod
        assert!(ref_matches(&web, "myapp", &live));
        assert!(ref_matches(&db, "myapp", &live));
        // by PID (as a string) when no live box bears that exact name
        assert!(ref_matches(&web, "100", &live));
        assert!(!ref_matches(&web, "101", &live));
        // NAME WINS: a ref equal to a live box name never falls through to the pid/pod branch - so a
        // box literally named "web" can't sweep a same-named pod, and a numeric name isn't shadowed.
        let numname = inst("100", 999, "grp");
        let live2: std::collections::HashSet<String> =
            ["100"].into_iter().map(String::from).collect();
        assert!(ref_matches(&numname, "100", &live2)); // matches by its NAME…
        let other = inst("x", 100, "grp"); // …and NOT by a coincidental pid == that name
        assert!(!ref_matches(&other, "100", &live2));
    }

    #[test]
    fn ref_matches_empty_ref_never_sweeps_standalone_boxes() {
        // A standalone box has pod == "". An empty ref (`kern stop ""`) must NOT match it via the pod
        // branch - otherwise one stray empty argument would stop/pause every standalone box at once.
        let empty = std::collections::HashSet::new();
        let solo = inst("solo", 7, "");
        assert!(!ref_matches(&solo, "", &empty));
        // …and an empty ref also can't match a real pod member (there's no pod named "").
        let member = inst("m", 8, "realpod");
        assert!(!ref_matches(&member, "", &empty));
    }

    #[test]
    fn matching_refs_dedups_a_box_selected_by_both_its_name_and_pod() {
        // `kern stop web mypod` where box `web` is a member of `mypod`: the box matches TWO refs but
        // must appear once (else stop would kill -SIGKILL a pid twice / double-print).
        let running = vec![inst("web", 10, "mypod"), inst("db", 11, "mypod")];
        let sel = boxes_matching_refs(running, &["web".into(), "mypod".into()]);
        assert_eq!(
            sel.len(),
            2,
            "web selected by name AND pod must not duplicate"
        );
        let names: Vec<&str> = sel.iter().map(|b| b.name.as_str()).collect();
        assert_eq!(names, vec!["web", "db"]);
    }

    #[test]
    fn a_box_named_like_a_pod_wins_over_the_pod_members() {
        // NAME-wins across the whole ref: a standalone box literally named `web` coexisting with a pod
        // also named `web` → `kern stop web` selects ONLY the standalone box, never the pod's members
        // (the pod branch is gated off whenever a live box bears that exact name).
        let running = vec![
            inst("web", 20, ""),      // standalone box literally named "web"
            inst("api", 21, "web"),   // a DIFFERENT box that belongs to a pod named "web"
            inst("cache", 22, "web"), // another member of pod "web"
        ];
        let sel = boxes_matching_refs(running, &["web".into()]);
        let names: Vec<&str> = sel.iter().map(|b| b.name.as_str()).collect();
        assert_eq!(names, vec!["web"], "name wins; pod members are not swept");
    }

    #[test]
    fn matching_refs_selects_two_pods_and_a_loose_name_together() {
        // `kern stop p1 p2 loner` sweeps every member of both pods plus the standalone - one pass,
        // stable order, no cross-contamination between pods.
        let running = vec![
            inst("a1", 30, "p1"),
            inst("b1", 31, "p2"),
            inst("a2", 32, "p1"),
            inst("loner", 33, ""),
            inst("c", 34, "p3"), // untouched
        ];
        let sel = boxes_matching_refs(running, &["p1".into(), "p2".into(), "loner".into()]);
        let mut names: Vec<&str> = sel.iter().map(|b| b.name.as_str()).collect();
        names.sort_unstable();
        assert_eq!(names, vec!["a1", "a2", "b1", "loner"]);
    }

    #[test]
    fn brackets_outside_quotes_ignores_strings() {
        // Deep validate audit: a `[`/`]` inside a string value must NOT count toward the multi-line
        // array balance - else `name = "has ] bracket"` would spuriously open/close an array and make
        // the validator silently skip the following lines.
        assert_eq!(brackets_outside_quotes("pins = [1, 2, 3]"), (1, 1)); // real array
        assert_eq!(brackets_outside_quotes(r#"name = "has ] bracket""#), (0, 0)); // ] in string
        assert_eq!(brackets_outside_quotes(r#"x = "[ open only""#), (0, 0)); // [ in string
        assert_eq!(brackets_outside_quotes("pins = ["), (1, 0)); // multi-line array open
        assert_eq!(brackets_outside_quotes("]"), (0, 1)); // multi-line array close
        assert_eq!(brackets_outside_quotes(r#"a = '][' single"#), (0, 0)); // single-quoted
    }

    #[test]
    fn parse_volumes_guards_targets() {
        // `parse_volumes` resolves the registry root from the process-global `XDG_RUNTIME_DIR`; hold
        // `TEST_ENV_LOCK` so a sibling test flipping that var under /tmp can't make `/tmp` look like an
        // ancestor of the (relocated) registry root and spuriously refuse a valid `-v`.
        let _env = crate::env_guard();
        // Bad targets are rejected before any mount.
        for bad in [
            "data:mnt",        // relative
            "data:/../escape", // traversal
            "data:/proc",      // shadows the box's proc
            "data:/sys",
            "data:/dev",
            "data:/",      // over the whole rootfs
            "data:/./x",   // dot component
            "data://proc", // leading-double-slash bypass - resolves to /proc at mount time
            "data://sys",
            "data://dev",
            "data:///dev", // triple slash too
            "data://dev/", // trailing slash after the bypass
        ] {
            assert!(
                parse_volumes(&[bad.into()]).is_err(),
                "should reject -v {bad}"
            );
        }
        // A subpath of an essential mount is allowed (use an existing host source to stay hermetic).
        assert!(
            parse_volumes(&["/tmp:/dev/foo".into()]).is_ok(),
            "a subpath like /dev/foo must be allowed"
        );
        assert!(parse_volumes(&["/tmp:/data".into()]).is_ok());
    }

    #[test]
    fn a_volume_source_that_resolves_onto_the_registry_is_refused_in_every_form() {
        // The anti-forgery gate canonicalizes the source BEFORE the overlap check, so every path form
        // that RESOLVES onto a trust-bearing registry dir - trailing slash, `.`/`..`, a symlink, or the
        // PARENT that contains it - must be refused, not just the exact literal. A test on the literal
        // alone would leave the equivalent forms unproven (adversarial pass, final round). Each must
        // fail with the OVERLAP message, not a source-not-found error, so the dirs are materialized
        // first.
        let _g = crate::env_guard();
        let tmp = std::env::temp_dir().join(format!("kern-forgegate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        // Canonicalize the base so a symlinked `/tmp` (rare, but real on some systems) can't make the
        // PARENT-form comparison inconsistent with what `parse_volumes` canonicalizes.
        let tmp = std::fs::canonicalize(&tmp).unwrap();
        crate::set_global_env("XDG_RUNTIME_DIR", &tmp);

        // Materialize instances/claims/exit so `canonicalize` of the forms below succeeds. Production
        // resolves the identity set non-creatingly, so the test must create the dirs explicitly.
        crate::registry::materialize_authoritative_dirs_for_test();
        assert!(
            !crate::registry::trusted_state_dirs().is_empty(),
            "registry state dirs were created"
        );
        let kern = tmp.join("kern");
        std::os::unix::fs::symlink(&kern, tmp.join("link")).unwrap();
        std::fs::create_dir_all(tmp.join("kern-other")).unwrap();

        let refused = |src: String| -> bool {
            parse_volumes(&[format!("{src}:/r")])
                .err()
                .map(|e| {
                    // THE PROPERTY, NOT ONE WORDING. This read "refusing to mount the kern
                    // registry" until 2026-11-12, when that sentence was found asserting that the
                    // path asked for IS the registry: on a WSLg host `-v /mnt/wslg:/mnt/wslg` was
                    // refused as "the kern registry (/mnt/wslg)" while the registry sits at
                    // /mnt/wslg/runtime-dir/kern. The refusal now names BOTH paths, so what this
                    // pins is that the source was refused and that kern's own state was named as
                    // the reason.
                    let m = e.to_string();
                    m.contains("refusing it") && m.contains("kern's own state")
                })
                .unwrap_or(false)
        };
        // The sentence says how the path relates to the state, in the three shapes there are.
        let msg = |src: &str| {
            parse_volumes(&[format!("{src}:/r")])
                .err()
                .map(|e| e.to_string())
                .unwrap_or_default()
        };
        let tk = tmp.join("kern");
        assert!(msg(&format!("{}", tk.display())).contains(" IS kern's own state"));
        assert!(msg(&format!("{}/instances", tk.display())).contains(" is inside kern's own state"));
        assert!(msg(&format!("{}", tmp.display())).contains(" contains kern's own state"));
        assert!(msg(&format!("{}", tk.display())).contains("`kern exec`"));
        let t = tmp.to_string_lossy().into_owned();
        for form in [
            format!("{t}/kern"),              // the exact dir
            format!("{t}/kern/"),             // trailing slash
            format!("{t}/./kern"),            // a `.` component
            format!("{t}/kern/../kern"),      // a `..` round-trip
            format!("{t}/kern/instances/.."), // `..` out of a subdir
            format!("{t}/kern/instances"),    // a trust-bearing subdir directly
            format!("{t}/kern/claims"),       // and another
            format!("{t}/kern/waitexit"), // the `ps -a` breadcrumb dir (forgeable exited records)
            format!("{t}/link"),          // a symlink resolving onto the registry
            t.clone(),                    // the PARENT that contains kern/
        ] {
            assert!(refused(form.clone()), "must refuse -v source {form}");
        }
        // PARAMETRIZED on the production list: every dir `trusted_state_dirs()` protects must be refused
        // directly. So a dir added there (as `waitexit/` was) is auto-covered here instead of needing a
        // new literal above - the literal list drifting from production is the exact gap that let
        // `waitexit/` ship unprotected.
        for d in crate::registry::trusted_state_dirs() {
            assert!(
                refused(d.to_string_lossy().into_owned()),
                "must refuse trusted state dir {d:?}"
            );
        }
        // A sibling that merely shares a name prefix stays mountable.
        assert!(
            parse_volumes(&[format!("{t}/kern-other:/r")]).is_ok(),
            "a sibling of the registry must stay mountable"
        );

        crate::unset_global_env("XDG_RUNTIME_DIR");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn cp_save_write_guard_follows_a_symlink_into_the_registry() {
        // `kern cp box:/x <dst>` / `kern save -o <dst>` write via `File::create`, which FOLLOWS a symlink
        // at `dst`. A parent-only check let a symlink final component (in a safe dir, pointing at the
        // registry) redirect the write onto a peer's posture record - a real forgery bypass. The guard
        // must follow the link to where the write LANDS. Covers a direct link, a link to a not-yet-existing
        // registry path, and a two-hop chain; a link to a safe target stays writable.
        let _g = crate::env_guard();
        let tmp = std::env::temp_dir().join(format!("kern-wguard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let tmp = std::fs::canonicalize(&tmp).unwrap();
        crate::set_global_env("XDG_RUNTIME_DIR", &tmp);
        crate::registry::materialize_authoritative_dirs_for_test();

        let safe = tmp.join("safe");
        std::fs::create_dir_all(&safe).unwrap();
        let instances = tmp.join("kern/instances");
        std::fs::write(instances.join("rec"), b"posture").unwrap();

        let g =
            |p: &std::path::Path| crate::secret::guard_host_write_path(&p.to_string_lossy(), "cp");
        // direct symlink onto an existing registry record
        let l1 = safe.join("l1");
        std::os::unix::fs::symlink(instances.join("rec"), &l1).unwrap();
        assert!(
            g(&l1).is_err(),
            "symlink onto a registry record must be refused"
        );
        // symlink onto a NOT-yet-existing registry path (write would CREATE it)
        let l2 = safe.join("l2");
        std::os::unix::fs::symlink(instances.join("newrec"), &l2).unwrap();
        assert!(
            g(&l2).is_err(),
            "symlink onto a new registry path must be refused"
        );
        // two-hop chain -> record
        let l3 = safe.join("l3");
        std::os::unix::fs::symlink(&l1, &l3).unwrap();
        assert!(
            g(&l3).is_err(),
            "a symlink chain into the registry must be refused"
        );
        // A FILE WRITTEN BESIDE THE REGISTRY IS NOT WRITTEN INTO IT. The runtime dir is an ANCESTOR of
        // the registry, which a MOUNT must never get (it exposes the whole tree under it); a single new
        // file there is one more entry next to `kern/`. Refusing it blocked `kern save -o
        // <runtime>/img.tar`, and every write next to a non-default `XDG_RUNTIME_DIR`. The two that stay
        // refused are asserted beside it: the name `kern` itself, where the registry lives, and a file
        // under a trust-bearing registry dir.
        assert!(
            g(&tmp.join("img.tar")).is_ok(),
            "a file beside the registry, in the runtime dir, must be writable"
        );
        assert!(
            g(&tmp.join("kern")).is_err(),
            "a file standing where the registry root is must be refused"
        );
        assert!(
            g(&instances.join("forged")).is_err(),
            "a new file inside a posture-record dir must be refused"
        );
        // NOR A FILE DIRECTLY IN THE ROOT under a box-data name: before kern made `logs/`, a file of
        // that name would stand where the directory has to be.
        let _ = std::fs::remove_dir_all(tmp.join("kern/logs"));
        assert!(
            g(&tmp.join("kern/logs")).is_err(),
            "a file named like a box-data directory, in the root itself, must be refused"
        );
        // A box-data child stays writable, as it is mountable.
        std::fs::create_dir_all(tmp.join("kern/logs")).unwrap();
        assert!(
            g(&tmp.join("kern/logs/out.txt")).is_ok(),
            "the box-data logs dir stays writable"
        );
        // a symlink onto a SAFE target stays writable, and a plain safe path too
        let good = safe.join("good");
        std::os::unix::fs::symlink(safe.join("target.txt"), &good).unwrap();
        assert!(
            g(&good).is_ok(),
            "a symlink to a safe target must stay writable"
        );
        assert!(
            g(&safe.join("plain.txt")).is_ok(),
            "an ordinary path must stay writable"
        );

        crate::unset_global_env("XDG_RUNTIME_DIR");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn parse_tmpfs_guards_hardened_mounts_incl_double_slash() {
        for bad in [
            "/proc",
            "/sys",
            "/dev",      // exact hardened roots
            "/proc/foo", // under a hardened root
            "//proc",
            "//sys",
            "//dev", // leading-double-slash bypass
            "///dev/x",
        ] {
            assert!(
                parse_tmpfs(&[bad.into()]).is_err(),
                "should reject --tmpfs {bad}"
            );
        }
        // A normal tmpfs path is fine.
        assert!(parse_tmpfs(&["/scratch".into()]).is_ok());
        assert!(parse_tmpfs(&["/var/cache:64m".into()]).is_ok());
    }

    /// `--tmpfs` speaks Docker's option list AND kern's bare size, because it is now the only place
    /// that speaks either.
    ///
    /// MEASURED DEFECT this pins, on 245 real `docker-compose.yml` files. kern had two tmpfs
    /// grammars: this one (`PATH:64m`) and kern-compose's rewriting of Docker's
    /// (`PATH:size=64m,mode=1770`). The rewriter decided which it held by asking whether the suffix
    /// contained an `=` at all, so an option list with none in it went through as a size:
    ///
    ///     compose  /run:rw                    "bad size 'rw'"       <- valid Docker, refused
    ///     compose  /run:exec                  "bad size 'exec'"     <- valid Docker, refused
    ///     box      /run:size=64m              "bad size 'size=64m'" <- what compose ACCEPTS
    ///     box      /run:64m                   accepted              <- what compose cannot produce
    ///
    /// The last two are one binary contradicting itself. Both spellings are accepted here now.
    ///
    /// AND AN UNKNOWN TOKEN IS AN ERROR, NOT A DROP, which is the half that keeps this honest: a
    /// silently ignored `sze=64m` is a tmpfs with no cap at all, and the caller who typed it has no
    /// way to find out.
    #[test]
    fn tmpfs_accepts_dockers_option_list_and_names_what_it_cannot_read() {
        let size_of = |spec: &str| -> Option<String> {
            parse_tmpfs(&[spec.into()])
                .ok()
                .and_then(|v| v.first().map(|m| m.size.clone()))
        };
        // Both spellings of a size, and both reach the same value.
        assert_eq!(size_of("/run:64m").as_deref(), Some("64m"));
        assert_eq!(size_of("/run:size=64m").as_deref(), Some("64m"));
        assert_eq!(
            size_of("/run:rw,noexec,nosuid,size=64m").as_deref(),
            Some("64m")
        );
        // Option lists with no size at all: accepted, and the size stays empty (kernel default).
        for spec in [
            "/run:rw",
            "/run:exec",
            "/run:noexec,nosuid",
            "/run:ro",
            "/run:mode=1770,uid=1000",
        ] {
            assert_eq!(
                size_of(spec).as_deref(),
                Some(""),
                "{spec} must parse with no size"
            );
        }
        // A typo is named, not dropped.
        for bad in [
            "/run:sze=64m",
            "/run:wat",
            "/run:size=wat",
            "/run:rw,nonsense",
        ] {
            assert!(
                parse_tmpfs(&[bad.into()]).is_err(),
                "{bad} must be refused, not ignored"
            );
        }
    }

    /// `/dev/shm` and `/dev/pts` are refused with their OWN sentences, not the generic one.
    ///
    /// Both are the most common `tmpfs:` entries a Docker user carries over, and both are already
    /// solved in kern, so the generic "it would shadow a hardened mount" sends the reader to
    /// conclude a problem exists that does not. The refusals stay; what the messages must do is say
    /// the mount is already there and what to use instead.
    #[test]
    fn the_two_dev_tmpfs_refusals_say_what_is_already_true() {
        let msg = |spec: &str| format!("{:?}", parse_tmpfs(&[spec.into()]).err());
        for spelling in ["/dev/shm", "//dev/shm", "/dev//shm", "/dev/shm/"] {
            let m = msg(spelling);
            assert!(
                m.contains("--memory") || m.contains("shm-size"),
                "{spelling}: {m}"
            );
        }
        for spelling in ["/dev/pts", "//dev/pts", "/dev/pts/"] {
            assert!(msg(spelling).contains("devpts"), "{spelling}");
        }
        // A neighbour that is NOT one of the two keeps the generic refusal: a message that fires on
        // the wrong path is worse than the generic one it replaces.
        let other = msg("/dev/shmx");
        assert!(other.contains("hardened"), "{other}");
    }

    #[test]
    fn image_command_resolution() {
        let img = kern_oci::ImageConfig {
            entrypoint: vec!["docker-entrypoint.sh".into()],
            cmd: vec!["redis-server".into()],
            ..Default::default()
        };
        // No user command → entrypoint + image Cmd.
        assert_eq!(
            resolve_image_command(&[], false, &img, None),
            vec!["docker-entrypoint.sh", "redis-server"]
        );
        // User command → entrypoint + user command (image Cmd dropped, docker-style).
        assert_eq!(
            resolve_image_command(&["redis-cli".into()], false, &img, None),
            vec!["docker-entrypoint.sh", "redis-cli"]
        );
        // --ssh + no command → keep-alive, ignore the image command.
        assert_eq!(
            resolve_image_command(&[], true, &img, None),
            vec!["sleep", "infinity"]
        );
        // No image config + no command → a shell (the --rootfs / bare case).
        let empty = kern_oci::ImageConfig::default();
        assert_eq!(
            resolve_image_command(&[], false, &empty, None),
            vec![DEFAULT_SHELL]
        );
        // No image config + user command → the user command unchanged.
        assert_eq!(
            resolve_image_command(&["echo".into(), "hi".into()], false, &empty, None),
            vec!["echo", "hi"]
        );

        // ── THE OVERRIDE, which is the whole of Docker's `--entrypoint` rule ──────────────────
        //
        // The image's ENTRYPOINT is replaced AND its CMD is discarded. Keeping the CMD would hand
        // `redis-server` to a program that never expected it. Docker documents the discard
        // explicitly, and it is the half that is easy to miss.
        assert_eq!(
            resolve_image_command(&[], false, &img, Some(&["/bin/sh".to_string()])),
            vec!["/bin/sh"],
            "an override with no command runs the override alone: the image's Cmd is not its args"
        );
        // With a command, the override takes it as its arguments.
        assert_eq!(
            resolve_image_command(
                &["-c".into(), "id".into()],
                false,
                &img,
                Some(&["/bin/sh".to_string()])
            ),
            vec!["/bin/sh", "-c", "id"]
        );
        // AN EXEC-FORM LIST, which is what repeating the flag builds.
        assert_eq!(
            resolve_image_command(
                &["id".into()],
                false,
                &img,
                Some(&["/bin/sh".to_string(), "-c".to_string()])
            ),
            vec!["/bin/sh", "-c", "id"]
        );
        // AN EMPTY OVERRIDE CLEARS the entrypoint (compose's `entrypoint: []`): the command runs
        // as argv[0] with nothing in front of it, and the image's Cmd is still discarded.
        assert_eq!(
            resolve_image_command(&["id".into()], false, &img, Some(&[])),
            vec!["id"]
        );
        // Cleared with no command at all: nothing is left to run, so the announced shell fallback
        // applies rather than silently resurrecting the image's own entrypoint.
        assert_eq!(
            resolve_image_command(&[], false, &img, Some(&[])),
            vec![DEFAULT_SHELL]
        );
        // `--ssh` still wins: the keep-alive is what holds the box open for sshd, and an override
        // that replaced it would leave the box exiting the moment it started.
        assert_eq!(
            resolve_image_command(&[], true, &img, Some(&["/bin/sh".to_string()])),
            vec!["sleep", "infinity"]
        );
    }

    #[test]
    fn restart_policy_parses_docker_names_only() {
        assert_eq!(RestartPolicy::parse("no"), Some(RestartPolicy::No));
        assert_eq!(
            RestartPolicy::parse("on-failure"),
            Some(RestartPolicy::OnFailure)
        );
        assert_eq!(RestartPolicy::parse("always"), Some(RestartPolicy::Always));
        assert_eq!(
            RestartPolicy::parse("unless-stopped"),
            Some(RestartPolicy::UnlessStopped)
        );
        // Unknown tokens don't parse - so a bare `--restart` won't swallow the next arg/command.
        assert_eq!(RestartPolicy::parse("sh"), None);
        assert_eq!(RestartPolicy::parse("--memory"), None);
        assert_eq!(RestartPolicy::parse(""), None);
        // Only always/unless-stopped are reboot-persistent (→ a systemd unit).
        assert!(RestartPolicy::Always.persistent() && RestartPolicy::UnlessStopped.persistent());
        assert!(!RestartPolicy::OnFailure.persistent() && !RestartPolicy::No.persistent());
    }

    #[test]
    fn systemd_quote_neutralizes_expansion_and_quoting() {
        // Plain arg is just wrapped.
        assert_eq!(systemd_quote("alpine"), "\"alpine\"");
        // `$` and `%` (systemd env/specifier expansion) are doubled so they stay literal.
        assert_eq!(systemd_quote("echo $(date +%s)"), "\"echo $$(date +%%s)\"");
        // Embedded quotes/backslashes are C-escaped so the ExecStart line stays parseable.
        assert_eq!(systemd_quote(r#"a"b\c"#), r#""a\"b\\c""#);
        // A newline or CR is its C escape: raw, it would end the `ExecStart=` line.
        assert_eq!(systemd_quote("a\nb\rc"), "\"a\\nb\\rc\"");
        // And a reader of the unit gets every argument back as it was given.
        for arg in [
            "alpine",
            "echo $(date +%s)",
            r#"a"b\c"#,
            "two\nlines\r",
            "100%$",
            "",
        ] {
            assert_eq!(
                crate::commands::systemd_unquote(&systemd_quote(arg)),
                arg,
                "{arg:?}"
            );
        }
    }

    /// `WORKDIR /app` + `COPY . .` is the shape most application Dockerfiles have, and joining the
    /// relative dot destination onto the workdir built `/app/.`, which `cp` cannot create. The
    /// neighbours that DID work are pinned too, because they are why the bug survived: `COPY . /app`
    /// and `COPY main.py .` both went down other paths.
    ///
    /// `..` must come out UNTOUCHED. Resolving it here would silently convert an escape that
    /// `sanitize_rootfs_rel` rejects into one it never sees.
    #[test]
    fn a_dot_destination_collapses_but_dotdot_survives_for_the_guard() {
        assert_eq!(collapse_dot_segments("/app/."), "/app");
        assert_eq!(collapse_dot_segments("/a/b/c/."), "/a/b/c");
        assert_eq!(collapse_dot_segments("/app/./sub"), "/app/sub");
        assert_eq!(collapse_dot_segments("//app//sub//"), "/app/sub");
        assert_eq!(collapse_dot_segments("/app"), "/app");
        // A destination that reduces to nothing is the rootfs itself, not the empty string.
        assert_eq!(collapse_dot_segments("/."), "/");
        assert_eq!(collapse_dot_segments("/"), "/");
        // Left for the guard to refuse, never resolved here.
        assert_eq!(collapse_dot_segments("/app/.."), "/app/..");
        assert_eq!(collapse_dot_segments("/../../etc"), "/../../etc");
        assert!(sanitize_rootfs_rel("..", &collapse_dot_segments("/app/..")[1..]).is_err());
    }

    #[test]
    fn sanitize_ref_is_traversal_free_and_collision_free() {
        // No `.`/`/`/`:` survive → a `..` ref can't build a `cache/..` traversal.
        for r in ["..", ".", "../../etc", "a/../b"] {
            let s = sanitize_ref(r);
            assert!(
                !s.contains('/') && s != ".." && s != "." && !s.split('-').any(|p| p == ".."),
                "{r} → {s} still looks traversal-ish"
            );
        }
        // Distinct refs that used to collapse together now differ (the hash suffix).
        assert_ne!(sanitize_ref("foo/bar"), sanitize_ref("foo_bar"));
        assert_ne!(sanitize_ref("alpine:3.19"), sanitize_ref("alpine:3_19"));
        // Same ref → same key (stable cache).
        assert_eq!(sanitize_ref("redis:alpine"), sanitize_ref("redis:alpine"));
    }

    #[test]
    fn an_old_sidecar_is_a_complete_entry_and_only_its_config_is_stale() {
        // The distinction this test exists for: an entry written by a kern that predates the format
        // stamp is COMPLETE (its rootfs is fine) and its CONFIG is out of date. Reading the stamp as
        // incompleteness sent the entry down the repair path, which clears the image dir first - and
        // an image whose layers hold subuid-owned files (postgres, mysql, redis, nginx) cannot have
        // that directory removed by the user that pulled it. EPERM, entry unusable until
        // `--pull always`. Measured by a later pass on a 66-image cache.
        let cache = std::env::temp_dir().join(format!("kern-cfgfmt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&cache);
        let safe = "some_image-0123456789abcdef";
        std::fs::create_dir_all(cache.join(safe).join("bin")).unwrap();
        std::fs::write(cache.join(safe).join("bin/sh"), b"#!/bin/sh\n").unwrap();
        std::fs::write(cache.join(format!("{safe}.ok")), b"some:image").unwrap();
        let cfg = cache.join(format!("{safe}.image"));
        // Exactly what an older kern wrote: fields, no `fmt` line.
        std::fs::write(&cfg, "entrypoint\t/entrypoint.sh\nenv\tPATH=/bin\n").unwrap();
        // The ownership sidecar the CALLER's cache carries, so the test is about the format stamp
        // whoever runs it: root's entries are complete only with their owner map recorded (see
        // `owners_match`), and as root this test failed on that, not on the stamp. MEASURED in WSL.
        std::fs::write(
            cache.join(format!("{safe}.owners")),
            crate::commands::imagecache::owner_map_signature(),
        )
        .unwrap();
        assert!(
            cache_entry_complete(&cache, safe),
            "an old sidecar must not make the entry look incomplete: that clears the rootfs"
        );
        assert!(!image_config_is_current(&cfg), "it IS out of date, though");
        // What the refresh writes back round-trips through the reader without losing a field, so the
        // offline fallback (keep the cached config, stamp it) keeps the box's identity.
        let kept = read_image_config(&cfg);
        write_image_config(&cfg, &kept).unwrap();
        assert!(image_config_is_current(&cfg));
        let after = read_image_config(&cfg);
        assert_eq!(after.entrypoint, vec!["/entrypoint.sh".to_string()]);
        assert_eq!(after.env, vec!["PATH=/bin".to_string()]);
        assert!(cache_entry_complete(&cache, safe));
        let _ = std::fs::remove_dir_all(&cache);
    }

    #[test]
    fn a_pod_member_keeps_its_mac_across_a_restart() {
        // A `veth` created without an address gets a RANDOM one, so a service stopped and started
        // came back on the same IP behind a different MAC and its peers held the old one in their
        // neighbour caches. MEASURED on this repo's acceptance matrix, identically on a laptop, a
        // VPS and three boards: `compose start` returns in 171 ms and the restarted service is
        // unreachable BY ITS PEERS for 29.3 seconds, while an untouched peer keeps answering. With
        // the address derived from the IP it is 176 ms.
        let mac = |a, b, c, d| kern_isolation::member_mac(std::net::Ipv4Addr::new(a, b, c, d));
        // Docker's scheme, which is what makes a stable MAC the familiar behaviour: `02:42` then the
        // four address bytes.
        assert_eq!(mac(10, 89, 0, 3), [0x02, 0x42, 10, 89, 0, 3]);
        // STABLE is the whole property: same address in, same address out, every time.
        assert_eq!(mac(10, 89, 0, 3), mac(10, 89, 0, 3));
        // Locally administered (bit 1 of the first octet) and unicast (bit 0 clear), or a switch is
        // entitled to ignore it.
        let m = mac(172, 30, 5, 9);
        assert_eq!(
            m[0] & 0b11,
            0b10,
            "must be locally administered and unicast"
        );
        // Distinct members get distinct addresses by construction, which is what makes this usable
        // as an identity inside the pod rather than merely deterministic.
        assert_ne!(mac(10, 89, 0, 3), mac(10, 89, 0, 4));
        assert_ne!(mac(10, 89, 0, 3), mac(10, 89, 1, 3));
    }

    #[test]
    fn the_base_copy_reaches_a_directory_owned_by_a_subordinate_uid() {
        // A Debian base ships `/var/cache/apt/archives/partial` at mode 0700, and after extraction it
        // is owned by a SUBORDINATE uid. `cp` run as the plain user cannot traverse it, so every
        // `build:` on such a base died in `copy_tree`: measured by a later pass on Sentry's
        // official file, 21 of 57 services, before anything started. `FROM alpine` worked, which is
        // what named the cause.
        //
        // THE SUBJECT IS ASKED FOR ITS CAPABILITY, not assumed to have it: without newuidmap/newgidmap
        // and a /etc/subuid allocation there is no subordinate range on this host, so the situation
        // cannot exist here and there is nothing to assert. That is a different statement from "the
        // copy works", and the test says which one it made.
        let root = std::env::temp_dir().join(format!("kern-subuidcp-{}", std::process::id()));
        crate::commands::rootfs::remove_dir_all_ranged(&root);
        let (src, dst) = (root.join("src"), root.join("dst"));
        std::fs::create_dir_all(src.join("shut")).unwrap();
        std::fs::write(src.join("shut/secret"), b"x").unwrap();
        std::fs::write(src.join("plain"), b"y").unwrap();
        // Make it look like an extracted Debian layer: owned by the first subordinate uid, 0700.
        let made = kern_isolation::with_id_mapped_userns(|ranged| {
            let shut = src.join("shut");
            let c = std::ffi::CString::new(shut.to_string_lossy().as_bytes()).unwrap();
            // uid 1 inside the map IS the first subordinate uid outside it - and only when there IS
            // a range: a single-uid map has nobody to give it to, so the situation cannot be built.
            if !ranged {
                return 1;
            }
            let owned = unsafe { libc::chown(c.as_ptr(), 1, 1) } == 0;
            let mode = unsafe { libc::chmod(c.as_ptr(), 0o700) } == 0;
            i32::from(!(owned && mode))
        });
        if !matches!(made, Ok(0)) {
            let _ = std::fs::remove_dir_all(&root);
            return; // no subordinate range on this host: the defect's precondition cannot be built
        }
        // CONTROL: the plain copy must really fail, or the test is passing for the wrong reason.
        let plain = std::process::Command::new("cp")
            .args(["-a", "--"])
            .arg(format!("{}/.", src.display()))
            .arg(root.join("control"))
            .output()
            .unwrap();
        assert!(
            !plain.status.success(),
            "the unprivileged copy SUCCEEDED, so this host does not have the situation the fix is for"
        );
        crate::commands::rootfs::copy_tree(&src, &dst).expect("copy_tree must retry as ns-root");
        assert!(dst.join("plain").exists());
        assert!(
            dst.join("shut").exists(),
            "the 0700 subuid dir did not make it across"
        );
        crate::commands::rootfs::remove_dir_all_ranged(&root);
    }

    #[test]
    fn every_field_the_sidecar_writes_reads_back() {
        // THE SIDECAR IS THE ONLY COPY, so a field the writer emits and the reader drops is a field
        // the box never sees - and it is invisible, because the file on disk looks right. That is
        // exactly how `hcstartint` was lost: written since 14/09, absent from the reader's outer
        // match, so it fell through to `_ => {}`. A cached image waited 300 s for its first probe
        // while the same image pulled fresh was healthy in 6, with an IDENTICAL file on disk.
        // Comparing the whole struct, not the fields I remember, is the point of this test.
        let want = kern_oci::ImageConfig {
            entrypoint: vec!["/entrypoint.sh".into(), "--flag".into()],
            cmd: vec!["postgres".into()],
            env: vec!["PATH=/bin".into(), "PGDATA=/var/lib/postgresql/data".into()],
            workdir: Some("/srv".into()),
            user: Some("999:999".into()),
            exposed_ports: vec![(5432, false), (1194, true)],
            volumes: vec!["/var/lib/postgresql/data".into(), "/backups".into()],
            stop_signal: Some("SIGQUIT".into()),
            // A VALUE OF SEVERAL LINES is one an image has: it was left out, and `sh -c` ran with nothing.
            labels: vec!["maintainer=a <b@c>".into(), "note=x\r\ny\\n\tz\n".into()],
            healthcheck: Some(kern_oci::ImageHealthcheck {
                test: vec!["CMD-SHELL".into(), "pg_isready\ntrue".into()],
                interval_ns: Some(300_000_000_000),
                timeout_ns: Some(5_000_000_000),
                start_period_ns: Some(300_000_000_000),
                start_interval_ns: Some(5_000_000_000),
                retries: Some(3),
            }),
            digest: Some(
                "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08".into(),
            ),
            repo_digest: Some(
                "sha256:4bc453b53cb3d914b45f4b250294236adba2c0e09ff6f03793949e7e39fd4cc1".into(),
            ),
            // A `created_by` with tabs, newlines and backslashes, and a step with no time,
            // comment or size: each field escaped so a step stays one line.
            history: vec![
                kern_oci::HistoryEntry {
                    created: Some("2025-01-02T03:04:05Z".into()),
                    created_by: "RUN a\tb \\\n  c\r".into(),
                    comment: Some("buildkit.dockerfile.v0".into()),
                    empty_layer: false,
                    layer_size: Some(3_630_321),
                },
                kern_oci::HistoryEntry {
                    created: None,
                    created_by: "CMD [\"sh\"]".into(),
                    comment: None,
                    empty_layer: true,
                    layer_size: None,
                },
            ],
            architecture: Some("arm64".into()),
            diff_ids: vec!["sha256:aa11".into(), "sha256:bb22".into()],
        };
        let path =
            std::env::temp_dir().join(format!("kern-sidecar-rt-{}.image", std::process::id()));
        write_image_config(&path, &want).unwrap();
        let got = read_image_config(&path);
        assert_eq!(format!("{got:?}"), format!("{want:?}"));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_record_is_read_again_for_a_value_of_lines_it_left_out() {
        let path = std::env::temp_dir().join(format!("kern-lines-{}.image", std::process::id()));
        let step = |by: &str| format!("history\t\t0\t\t{by}\t\n");
        for (body, current) in [
            (format!("fmt\t4\n{}", step("CMD [\"a\\\\nb\"]")), true),
            (format!("fmt\t3\ncmd\tsh\n{}", step("CMD [\"sh\"]")), true),
            (format!("fmt\t3\n{}", step("CMD [\"a\\\\nb\"]")), false),
            (format!("fmt\t3\n{}", step("ENV A=a\\nb")), false),
            (
                format!("fmt\t3\n{}", step("/bin/sh -c #(nop)  CMD [\"a\\\\nb\"]")),
                false,
            ),
            // WHAT A STEP RAN is no value of the image's.
            (format!("fmt\t3\n{}", step("RUN a \\\\\\n b")), true),
            ("fmt\t3\ncmd\tsh\n".to_string(), false),
            (format!("fmt\t2\n{}", step("CMD [\"sh\"]")), false),
        ] {
            std::fs::write(&path, &body).unwrap();
            assert_eq!(image_config_is_current(&path), current, "{body:?}");
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn layer_cache_key_helpers() {
        // Deterministic + chained: same inputs → same key; a changed repr OR a changed parent key
        // → different key (so a change busts this layer and everything after it).
        let k0 = layer_key("base", "RUN a");
        assert_eq!(k0, layer_key("base", "RUN a"));
        assert_ne!(k0, layer_key("base", "RUN b")); // repr changed
        assert_ne!(k0, layer_key("other", "RUN a")); // parent key changed
        assert_eq!(k0.len(), 32); // 128-bit hex
                                  // chain_top_first stacks top (last) first, base (first) last - overlayfs shadow order.
        assert_eq!(
            chain_top_first(&["base".into(), "l1".into(), "l2".into()]),
            vec!["l2".to_string(), "l1".into(), "base".into()]
        );
    }

    #[test]
    fn content_hash_changes_with_content() {
        let d = format!("/tmp/.kern-ch-{}", std::process::id());
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(format!("{d}/a"), b"one").unwrap();
        let p = std::path::Path::new(&d);
        let h1 = content_hash(p, p, None);
        assert_eq!(h1, content_hash(p, p, None)); // stable
        std::fs::write(format!("{d}/a"), b"two").unwrap();
        assert_ne!(h1, content_hash(p, p, None)); // content changed
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A SOURCE OUTSIDE THE CONTEXT IS NOT READ, not even to be hashed, and a leading `/` is the
    /// context's root: `COPY /` used to hash the host's whole filesystem (every file under the
    /// user's home was opened) and `COPY /app.py` looked for the host's `/app.py`.
    #[test]
    fn a_source_outside_the_context_is_never_read() {
        let base = std::env::temp_dir().join(format!("kern-ctxroot-{}", std::process::id()));
        let ctx = base.join("ctx");
        let _ = std::fs::create_dir_all(&ctx);
        let _ = std::fs::write(base.join("outside"), b"secret");
        let _ = std::fs::write(ctx.join("app.py"), b"x");
        assert_eq!(rootfs::context_path(&ctx, "/"), ctx.join(""));
        assert_eq!(rootfs::context_path(&ctx, "/app.py"), ctx.join("app.py"));
        assert_eq!(rootfs::context_path(&ctx, "app.py"), ctx.join("app.py"));
        assert_eq!(
            content_hash(&rootfs::context_path(&ctx, "../outside"), &ctx, None),
            "outside-the-context"
        );
        assert_ne!(
            content_hash(&rootfs::context_path(&ctx, "/app.py"), &ctx, None),
            "outside-the-context"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// `/`, `.` and their spellings name a `COPY --from` source's root; anything else does not.
    #[test]
    fn a_root_source_is_recognised_in_every_spelling() {
        for s in ["/", ".", "./", "//.", "/./"] {
            assert!(is_root_source(s), "{s}");
        }
        for s in ["/d", "./d", "..", "d"] {
            assert!(!is_root_source(s), "{s}");
        }
    }

    #[test]
    fn content_hash_respects_dockerignore() {
        // An ignored file must NOT contribute to the key (mirrors what COPY actually keeps): editing
        // `secret.env` when `.dockerignore` excludes it leaves the key unchanged, and a real file does
        // change it. Guards the cache-correctness + don't-hash-ignored-bytes fix.
        let d = format!("/tmp/.kern-chi-{}", std::process::id());
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(format!("{d}/.dockerignore"), b"secret.env\nnode_modules\n").unwrap();
        std::fs::write(format!("{d}/app.txt"), b"code").unwrap();
        std::fs::write(format!("{d}/secret.env"), b"KEY=1").unwrap();
        std::fs::create_dir_all(format!("{d}/node_modules/x")).unwrap();
        std::fs::write(format!("{d}/node_modules/x/big"), b"junk").unwrap();
        let p = std::path::Path::new(&d);
        let ig = crate::dockerignore::DockerIgnore::load(p);
        assert!(ig.is_some(), "the .dockerignore should load");
        let base = content_hash(p, p, ig.as_ref());
        // Changing an IGNORED file leaves the key unchanged.
        std::fs::write(format!("{d}/secret.env"), b"KEY=changed").unwrap();
        std::fs::write(format!("{d}/node_modules/x/big"), b"junk-changed").unwrap();
        assert_eq!(
            base,
            content_hash(p, p, ig.as_ref()),
            "ignored change must not bust"
        );
        // Changing a KEPT file does bust the key.
        std::fs::write(format!("{d}/app.txt"), b"code2").unwrap();
        assert_ne!(
            base,
            content_hash(p, p, ig.as_ref()),
            "kept change must bust"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// `--entrypoint` AND THE USER RESOLUTION ARE INDEPENDENT, and that is asserted rather than
    /// assumed.
    ///
    /// The residual on the `USER` change: reading `GetExecUser` says WHAT
    /// runc computes, not WHETHER the identity is resolved at the same point in the chain relative
    /// to an entrypoint override. The differential against a real Docker is still open and needs a
    /// host that has one; what CAN be settled here is the half that lives in this codebase.
    ///
    /// `resolve_image_command` decides ARGV and `resolve_image_user` decides IDENTITY. They take
    /// different inputs and neither reads the other's output, so an override of one cannot move the
    /// other. Asserted on the same image config, across the whole entrypoint matrix.
    #[test]
    fn an_entrypoint_override_does_not_move_the_resolved_user() {
        let root = std::env::temp_dir().join(format!("kern-epuser-{}", std::process::id()));
        let etc = root.join("etc");
        std::fs::create_dir_all(&etc).expect("the fixture rootfs");
        std::fs::write(
            etc.join("passwd"),
            "root:x:0:0:root:/root:/bin/sh\nsvc:x:1000:0:svc:/:/bin/sh\n",
        )
        .expect("passwd");
        let lower = vec![root.to_string_lossy().into_owned()];

        let img = kern_oci::ImageConfig {
            entrypoint: vec!["/entry.sh".into()],
            cmd: vec!["serve".into()],
            user: Some("1000".into()),
            ..Default::default()
        };

        // The identity the image asks for, resolved once.
        let expected = resolve_image_user("1000", &lower);
        assert_eq!(
            expected,
            Some((1000, 0)),
            "the fixture must exercise gid != uid"
        );

        // Every entrypoint shape, against the same image: none of them may change the identity,
        // because the identity is not an input to any of them.
        for ep in [
            None,
            Some(&[][..]),
            Some(&["/bin/sh".to_string()][..]),
            Some(&["/bin/sh".to_string(), "-c".to_string()][..]),
        ] {
            let _argv = resolve_image_command(&[], false, &img, ep);
            assert_eq!(
                resolve_image_user("1000", &lower),
                expected,
                "an entrypoint override changed the resolved user"
            );
        }

        // AND THE CONTROL IN THE OTHER DIRECTION: the entrypoint override IS taking effect, or the
        // loop above would be asserting stability across four identical no-ops.
        assert_eq!(
            resolve_image_command(&[], false, &img, None),
            vec!["/entry.sh", "serve"],
            "with no override the image's entrypoint and cmd both stand"
        );
        assert_eq!(
            resolve_image_command(&[], false, &img, Some(&["/bin/sh".to_string()])),
            vec!["/bin/sh"],
            "with an override the image's entrypoint is replaced and its cmd discarded"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    /// `--cpus` ABOVE THE HOST IS REFUSED WITH DOCKER'S WORDS; EQUAL IS NOT ABOVE.
    ///
    /// The boundary is asserted on the predicate as well as on the result: a mutation of `>` into
    /// `>=` refuses `--cpus N` on an N-CPU host, which is asking for the machine. The host count is
    /// read rather than assumed, so this asserts the RULE on whatever machine it runs.
    #[test]
    fn cpus_above_the_host_are_refused_as_docker_refuses_them() {
        let _g = crate::env_guard();
        let host = host_cpu_count() as f64;
        assert!(host >= 1.0, "a host with no CPUs cannot run this suite");
        assert!(matches!(check_cpus(None, CpuSource::Flag), Ok(None)));
        assert!(matches!(check_cpus(Some(0.5), CpuSource::Flag), Ok(Some(c)) if c == 0.5));
        assert!(
            matches!(check_cpus(Some(host), CpuSource::Flag), Ok(Some(c)) if c == host),
            "exactly the machine is accepted"
        );
        assert!(!cpus_exceed_host(host, host), "equal is not above");
        assert!(
            cpus_exceed_host(host + 0.001, host),
            "any excess at all is above"
        );
        let msg = match check_cpus(Some(host + 1.0), CpuSource::Flag) {
            Err(e) => e.to_string(),
            Ok(v) => panic!("--cpus above the host must be refused, got {v:?}"),
        };
        let n = host as u64;
        assert!(
            msg.contains(&format!(
                "range of CPUs is from 0.01 to {n}.00, as there are only {n} CPUs available"
            )),
            "Docker's sentence, got {msg}"
        );
        assert!(msg.contains("--cpus"), "names the flag, got {msg}");
        let from_profile = match check_cpus(Some(host * 100.0), CpuSource::Profile) {
            Err(e) => e.to_string(),
            Ok(v) => panic!("a profile above the host must be refused too, got {v:?}"),
        };
        assert!(
            from_profile.contains("the profile's cpus"),
            "names the profile, got {from_profile}"
        );
    }

    /// The CPU-list arithmetic `--cpuset-cpus` is checked with, on SYNTHETIC host lists, so the case
    /// that a count cannot see (a CPU offline in the middle) is asserted on any machine.
    #[test]
    fn a_cpuset_is_available_only_when_every_cpu_it_names_is_online() {
        assert_eq!(cpu_list_ranges("0-3,6"), Some(vec![(0, 3), (6, 6)]));
        assert_eq!(
            cpu_list_ranges("4-5,0-3"),
            Some(vec![(0, 5)]),
            "adjacent ranges merge"
        );
        assert_eq!(
            cpu_list_ranges("6-4"),
            Some(vec![(4, 6)]),
            "a reversed range is the range"
        );
        assert_eq!(cpu_list_ranges("0,x"), None);
        let host = "0-3,6";
        assert_eq!(cpus_all_available("0", host), Some(true));
        assert_eq!(cpus_all_available("0-3", host), Some(true));
        assert_eq!(cpus_all_available("1,3,6", host), Some(true));
        assert_eq!(cpus_all_available("3-4", host), Some(false), "4 is offline");
        assert_eq!(cpus_all_available("5", host), Some(false), "5 is offline");
        assert_eq!(
            cpus_all_available("7", host),
            Some(false),
            "one past the last"
        );
        assert_eq!(cpus_all_available("0-4294967295", host), Some(false));
        assert_eq!(cpus_all_available("0,x", host), None, "left to the backend");
        // Merged both ways: a request split across adjacent items of the host list is still whole.
        assert_eq!(cpus_all_available("2-5", "0-3,4-5"), Some(true));
    }

    /// `--cpuset-cpus` on THIS host: the last online CPU is accepted untouched, one past it is
    /// refused with Docker's sentence, and so is a list in which only some CPUs exist (it used to be
    /// clamped to that subset). `--cpuset-cpus 28` on a 28-CPU machine once reached systemd, which
    /// applied nothing and exited 0 with every CPU free: never handed on.
    #[test]
    fn a_cpuset_naming_a_missing_cpu_is_refused_as_docker_refuses_it() {
        let _g = crate::env_guard();
        let online = online_cpu_list();
        let last = cpu_list_ranges(&online)
            .and_then(|r| r.last().map(|&(_, hi)| hi))
            .unwrap_or(0);
        assert!(matches!(check_cpuset(None, CpuSource::Flag), Ok(None)));
        assert_eq!(
            check_cpuset(Some(last.to_string()), CpuSource::Flag)
                .ok()
                .flatten(),
            Some(last.to_string()),
            "the last online CPU is accepted as written"
        );
        for asked in [
            format!("{}", last + 1),
            format!("0,{}", last + 1),
            "0-9999".to_string(),
        ] {
            let msg = match check_cpuset(Some(asked.clone()), CpuSource::Flag) {
                Err(e) => e.to_string(),
                Ok(v) => panic!("--cpuset-cpus {asked} must be refused here, got {v:?}"),
            };
            assert!(
                msg.contains(&format!(
                    "requested CPUs are not available - requested {asked}, available: {online}"
                )),
                "Docker's sentence with both lists, got {msg}"
            );
        }
        let from_profile = match check_cpuset(Some(format!("{}", last + 1)), CpuSource::Profile) {
            Err(e) => e.to_string(),
            Ok(v) => panic!("a profile's missing CPU must be refused too, got {v:?}"),
        };
        assert!(
            from_profile.contains("the profile's cpuset"),
            "got {from_profile}"
        );
    }

    #[test]
    fn flat_image_key_is_content_addressed_and_ignore_aware() {
        let _g = crate::env_guard();
        // Guards the flat-build cache key: content-addressed (a changed Dockerfile / copied file busts
        // it → never a stale image) yet ignore-aware (an ignored file's change does NOT bust it).
        use crate::dockerfile::Instr;
        let _g = crate::env_guard();
        let d = format!("/tmp/.kern-fk-{}", std::process::id());
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(format!("{d}/node_modules")).unwrap();
        std::fs::write(format!("{d}/app.txt"), b"v1").unwrap();
        std::fs::write(format!("{d}/secret.env"), b"S").unwrap();
        std::fs::write(format!("{d}/node_modules/big"), b"junk").unwrap();
        std::fs::write(format!("{d}/.dockerignore"), b"node_modules\nsecret.env\n").unwrap();
        let ctx = std::path::Path::new(&d);
        let ig = crate::dockerignore::DockerIgnore::load(ctx);
        let instrs = vec![
            Instr::From {
                image: "scratch".into(),
                as_name: None,
            },
            Instr::Copy {
                srcs: vec![".".into()],
                dst: "/app".into(),
                from: None,
                chmod: None,
                chown: None,
                unpack: false,
                pick: Default::default(),
            },
        ];
        let key = |c: &std::path::Path| flat_image_key("base", &instrs, c, c, ig.as_ref());
        let k0 = key(ctx);
        assert_eq!(k0, key(ctx), "stable across calls");
        // Changing an IGNORED file must NOT move the key.
        std::fs::write(format!("{d}/secret.env"), b"CHANGED").unwrap();
        std::fs::write(format!("{d}/node_modules/big"), b"CHANGED").unwrap();
        assert_eq!(k0, key(ctx), "ignored change must not move the key");
        // Changing a KEPT file MUST move the key.
        std::fs::write(format!("{d}/app.txt"), b"v2").unwrap();
        assert_ne!(k0, key(ctx), "kept change must move the key");
        // A different instruction set (different dst) MUST move the key even with identical files.
        let instrs2 = vec![
            Instr::From {
                image: "scratch".into(),
                as_name: None,
            },
            Instr::Copy {
                srcs: vec![".".into()],
                dst: "/other".into(),
                from: None,
                chmod: None,
                chown: None,
                unpack: false,
                pick: Default::default(),
            },
        ];
        assert_ne!(
            key(ctx),
            flat_image_key("base", &instrs2, ctx, ctx, ig.as_ref()),
            "different instructions → different key"
        );
        // A different base lower MUST move the key.
        assert_ne!(
            key(ctx),
            flat_image_key("base2", &instrs, ctx, ctx, ig.as_ref()),
            "different base → different key"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn compose_pod_name_is_docker_s_project_name() {
        // MEASURED on Docker Compose 5.3.1: the directory's name, lower case, only `[a-z0-9_-]`,
        // without a leading `_`/`-`; two directories of one name are one project, as there.
        let root = std::env::temp_dir().join(format!("kern-pn-{}", std::process::id()));
        for d in [
            "My.App_X",
            "__-x",
            "___",
            "a/usbim-assets",
            "b/usbim-assets",
        ] {
            let _ = std::fs::create_dir_all(root.join(d));
        }
        let f = |d: &str| {
            root.join(d)
                .join("compose.yml")
                .to_string_lossy()
                .into_owned()
        };
        assert_eq!(compose_pod_name(&f("My.App_X")), "myapp_x");
        assert_eq!(compose_pod_name(&f("__-x")), "x");
        assert_eq!(compose_pod_name(&f("___")), "");
        assert_eq!(compose_pod_name(&f("a/usbim-assets")), "usbim-assets");
        assert_eq!(
            compose_pod_name(&f("a/usbim-assets")),
            compose_pod_name(&f("b/usbim-assets"))
        );
        assert_eq!(normalize_project_name("Bad Name"), "badname");
        // The name kern used before is still derivable, for a stack running under it.
        let old = legacy_pod_name(&f("a/usbim-assets"));
        assert!(old.starts_with("usbim-assets-") && old.len() == "usbim-assets-".len() + 8);
        assert_ne!(old, legacy_pod_name(&f("b/usbim-assets")));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn run_batching_helpers() {
        // Only the shell form is batchable.
        assert_eq!(
            run_shell_script(&["/bin/sh".into(), "-c".into(), "echo hi".into()]),
            Some("echo hi")
        );
        assert_eq!(run_shell_script(&["node".into(), "app.js".into()]), None);
        // Single quoting is `'\''`-safe.
        assert_eq!(shell_quote_single("a'b"), "'a'\\''b'");
        // A single script isn't re-wrapped.
        assert_eq!(
            combine_run_scripts(&["echo hi"]),
            vec!["/bin/sh", "-c", "echo hi"]
        );
        // Multiple scripts → each in its own subshell, `&&`-chained (fail-fast) and quoting-safe.
        assert_eq!(
            combine_run_scripts(&["a", "it's b"]),
            vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                "/bin/sh -c 'a' && /bin/sh -c 'it'\\''s b'".to_string(),
            ]
        );
    }

    #[test]
    fn image_config_sidecar_round_trips() {
        let c = kern_oci::ImageConfig {
            entrypoint: vec!["/entry".into()],
            cmd: vec!["-c".into(), "run".into()],
            env: vec!["A=1".into(), "B=2".into()],
            workdir: Some("/app".into()),
            user: Some("1000:1000".into()),
            exposed_ports: vec![(80, false), (53, true)],
            volumes: vec!["/data".into()],
            stop_signal: Some("SIGQUIT".into()),
            // A label carrying a `=` in its VALUE, which is the shape that breaks a reader splitting
            // on the last separator instead of the first.
            labels: vec!["k=v=w".into(), "team=infra".into()],
            healthcheck: Some(kern_oci::ImageHealthcheck {
                test: vec!["CMD-SHELL".into(), "test -f /ready".into()],
                interval_ns: Some(30_000_000_000),
                timeout_ns: Some(5_000_000_000),
                start_period_ns: Some(2_000_000_000),
                start_interval_ns: None,
                retries: Some(4),
            }),
            digest: Some(
                "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08".into(),
            ),
            repo_digest: Some(
                "sha256:4bc453b53cb3d914b45f4b250294236adba2c0e09ff6f03793949e7e39fd4cc1".into(),
            ),
            history: Vec::new(),
            architecture: Some("arm64".into()),
            diff_ids: Vec::new(),
        };
        let dir = std::env::temp_dir().join(format!("kern-imgcfg-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let f = dir.join("x.image");
        write_image_config(&f, &c).expect("write the config sidecar");
        // A write that cannot happen must be reported, not discarded. The sidecar used to be written
        // with `let _ =`, so an image could be cached and announced ready with no entrypoint, no env
        // and no user, and the box silently fell back to a shell. Forced here with a path whose
        // parent does not exist, which fails on every filesystem.
        assert!(
            write_image_config(&dir.join("no-such-dir").join("x.image"), &c).is_err(),
            "an unwritable config sidecar must be an error, not a silent no-op"
        );
        let r = read_image_config(&f);
        assert_eq!(r.entrypoint, c.entrypoint);
        assert_eq!(r.cmd, c.cmd);
        assert_eq!(r.env, c.env);
        assert_eq!(r.workdir, c.workdir);
        assert_eq!(r.user, c.user);
        assert_eq!(
            r.exposed_ports, c.exposed_ports,
            "the image's EXPOSE (used by the pod port-collision warning) must survive the sidecar"
        );
        // THE SIDECAR IS THE ONLY COPY: a field that does not round-trip is a field the box never
        // sees, however correctly the registry blob was parsed. `STOPSIGNAL` decides which signal
        // stops the service, and the healthcheck decides whether `depends_on: service_healthy` ever
        // completes, so both fail SILENTLY when they are dropped here.
        assert_eq!(r.stop_signal, c.stop_signal);
        assert_eq!(
            r.healthcheck, c.healthcheck,
            "the image's HEALTHCHECK (command, order, and every number) must survive the sidecar"
        );
        // A NUMBER LINE WITHOUT A COMMAND IS NOT A CHECK. Read on its own it would build a
        // healthcheck with no command, and a check with nothing to run can never turn healthy.
        let orphan = dir.join("orphan.image");
        std::fs::write(
            &orphan,
            "hcinterval	30
stopsignal	SIGTERM
",
        )
        .expect("write");
        let o = read_image_config(&orphan);
        assert!(o.healthcheck.is_none(), "numbers alone are not a check");
        assert_eq!(o.stop_signal.as_deref(), Some("SIGTERM"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// THE STOP SIGNAL MUST REACH A WORKLOAD EXACTLY ONCE.
    ///
    /// `stop` signals every box in phase 1 so a stack tears down in parallel, and
    /// `kill_box_graceful` then sent the SAME signal again. A shell trap is re-entered on the second
    /// delivery, so a handler taking 2 s took 4 s (MEASURED at 4006, 4007 and 4007 ms across three
    /// runs, against 2005/2007/2006 ms after the fix, with the box's own log showing the trap
    /// entered twice and then once). Latency is the smaller half: a shutdown handler that flushes,
    /// deregisters or writes a final record ran twice for every `kern stop`.
    ///
    /// A SOURCE SCAN, because the double delivery is invisible at either call site: phase 1 is in
    /// one file and the re-send in another, and the only thing that connects them is the parameter.
    /// No runtime assertion can see a caller that passes the wrong one.
    #[test]
    fn the_stop_signal_is_sent_by_exactly_one_of_the_two_phases() {
        // The graceful send must be GUARDED by the parameter, not unconditional.
        let life = include_str!("lifecycle.rs");
        let guard = format!("if {} == GraceSignal::Send {{", "pre");
        assert_eq!(
            life.matches(&guard).count(),
            2,
            "both the pidfd path and the group-only fallback must skip the send when the caller              already signalled"
        );

        // And `stop`, which DOES signal in phase 1, must say so at EVERY call site: the graceful
        // teardown, and the sweep of a box whose workload had already exited.
        let insp = include_str!("inspect.rs");
        let call = "kill_box_graceful(";
        let sites: Vec<&str> = insp
            .match_indices(call)
            .map(|(at, _)| {
                // The call's own arguments: up to the parenthesis that closes it.
                let after = &insp[at + call.len()..];
                let mut depth = 1usize;
                let end = after
                    .char_indices()
                    .find(|&(_, c)| {
                        match c {
                            '(' => depth += 1,
                            ')' => depth -= 1,
                            _ => {}
                        }
                        depth == 0
                    })
                    .map_or(after.len(), |(i, _)| i);
                &after[..end]
            })
            .collect();
        assert_eq!(
            sites.len(),
            2,
            "the two call sites in `stop`, or this test is checking the wrong ones"
        );
        for args in sites {
            assert!(
                args.contains("GraceSignal::AlreadySent"),
                "`stop` signals every box in phase 1, so phase 2 must not send it again; got: {args}"
            );
        }
    }

    #[test]
    fn hostname_validation() {
        assert_eq!(validate_hostname(None).unwrap(), None);
        assert_eq!(
            validate_hostname(Some("my-box.1")).unwrap().as_deref(),
            Some("my-box.1")
        );
        for bad in [
            "-lead",
            "trail-",
            ".dot",
            "has/slash",
            "sp ace",
            &"x".repeat(65),
        ] {
            assert!(
                validate_hostname(Some(bad)).is_err(),
                "should reject {bad:?}"
            );
        }
    }

    /// KERN MUST NOT GENERATE A NAME KERN THEN REFUSES.
    ///
    /// A service with `build:` and no `image:` gets a synthesised tag built from its box name, and
    /// the box name carries the project directory. MEASURED on the real repository
    /// `alitarhinisv/Notes-FE`: the clone directory produced
    /// `kern-compose-alitarhinisvNotes-FE-…:latest` and `kern build` refused it, because OCI
    /// repository names are lowercase. The project builds under Docker and could not start at all
    /// here, and the refusal told the user to fix a name they had never typed.
    #[test]
    fn a_synthesized_build_tag_is_always_a_valid_oci_reference() {
        // The case that broke: a capital letter anywhere in the project or service name.
        let t = synthesized_build_tag("alitarhinisvNotes-FE-84bf8e84-app");
        assert_eq!(t, "kern-compose-alitarhinisvnotes-fe-84bf8e84-app:latest");
        assert!(
            !t.chars().any(|c| c.is_ascii_uppercase()),
            "an OCI repository name is lowercase: {t}"
        );
        // Already-lowercase names are unchanged, so nothing that worked before moves.
        assert_eq!(
            synthesized_build_tag("proj-abc123-api"),
            "kern-compose-proj-abc123-api:latest"
        );
        // Digits, dashes and underscores survive: they are all legal in a repository name.
        assert_eq!(synthesized_build_tag("a_b-9"), "kern-compose-a_b-9:latest");
    }

    /// THE HOST'S PUBLISH POLICY IS A CEILING, NOT A DEFAULT, AND IT IS NEVER SILENT.
    ///
    /// An operator who writes `[kern] publish_bind = "127.0.0.1"` is saying "nothing on this host is
    /// published beyond loopback". A policy any compose file could defeat by writing
    /// `0.0.0.0:8080:80` would not be a policy, so it overrides a WRITTEN address too, and the caller
    /// reports how many specs it moved.
    ///
    /// `None` is the shipped behaviour and must be a true no-op: it is what every box gets when there
    /// is no `kern.toml`, which is most hosts.
    #[test]
    fn the_publish_policy_overrides_even_a_written_address_and_counts_what_it_moved() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        let pm = |bind, host| kern_isolation::PortMap {
            bind,
            implicit: false,
            host,
            box_port: 80,
            udp: false,
            host_pool: None,
        };
        const LO: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
        const ANY: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);

        // No policy: nothing moves, nothing is reported.
        let mut ports = vec![pm(ANY, 8080), pm(LO, 8081)];
        let before = ports.clone();
        assert_eq!(apply_publish_policy(&mut ports, None), 0);
        assert_eq!(ports, before, "the shipped behaviour must be a no-op");

        // Loopback policy: the wildcard moves, the one already on loopback does not, and only the
        // moves are counted - a count that included the no-ops would report a change that did not
        // happen.
        let mut ports = vec![pm(ANY, 8080), pm(LO, 8081), pm(ANY, 8082)];
        assert_eq!(apply_publish_policy(&mut ports, Some(LO)), 2);
        assert!(ports.iter().all(|p| p.bind == LO));

        // A WRITTEN `0.0.0.0` is overridden too: that is what makes it a ceiling.
        let mut ports = vec![pm(ANY, 9090)];
        assert_eq!(apply_publish_policy(&mut ports, Some(LO)), 1);
        assert_eq!(ports[0].bind, LO);

        // And the policy can also be the wide one, which moves an explicit loopback the other way.
        let mut ports = vec![pm(LO, 9091)];
        assert_eq!(apply_publish_policy(&mut ports, Some(ANY)), 1);
        assert_eq!(ports[0].bind, ANY);

        // IPv6 IS HELD TO THE SAME CEILING: a loopback policy moves `[::]` to `[::1]`, so the policy
        // cannot be walked around through an IPv6 spec. A default bind's twin moves with its IPv4
        // half and is not counted a second time.
        let mut ports = crate::ports::parse("8080:80").unwrap_or_default();
        ports.extend(crate::ports::parse("[::]:8081:80").unwrap_or_default());
        assert_eq!(apply_publish_policy(&mut ports, Some(LO)), 2);
        let v6: Vec<IpAddr> = ports
            .iter()
            .filter(|p| p.bind.is_ipv6())
            .map(|p| p.bind)
            .collect();
        assert_eq!(v6, vec![IpAddr::V6(Ipv6Addr::LOCALHOST); 2], "{ports:?}");
    }

    /// THE OPTIONS KERN CAN APPLY MUST BE APPLIED, AND THE HARDENING FLOOR MUST NOT BE REACHABLE.
    ///
    /// `mode=`, `noexec` and `ro` used to be parsed, recognised, and announced as "not applied": the
    /// second element of a `(path, size)` tuple had nowhere to put them. `nosuid` and `nodev` are a
    /// different case and stay unreachable on purpose - a `suid` or `dev` token asks kern to be less
    /// confining than it is, which is the one thing a file it was handed may not decide.
    ///
    /// The mode is checked HERE because it travels to `mount(2)` as text: a value the kernel cannot
    /// parse makes the whole mount fail, and the box would be missing its `/tmp` with nothing said.
    #[test]
    fn tmpfs_applies_mode_noexec_and_ro_and_never_relaxes_nosuid_nodev() {
        let one = |spec: &str| -> kern_isolation::TmpfsMount {
            parse_tmpfs(&[spec.into()])
                .expect("valid spec")
                .into_iter()
                .next()
                .expect("one mount")
        };

        let m = one("/run:size=16m,mode=0755,noexec");
        assert_eq!(m.size, "16m");
        assert_eq!(m.mode, "0755");
        assert!(m.noexec, "noexec must reach the mount");
        assert!(!m.read_only);

        let ro = one("/run:ro");
        assert!(ro.read_only, "ro must reach the mount");

        // `exec` and `rw` are kern's defaults, so they are satisfied by doing nothing - and must not
        // be reported as unsupported either.
        let dflt = one("/run:rw,exec");
        assert!(!dflt.noexec && !dflt.read_only && dflt.mode.is_empty());

        // The floor: asking for `suid`/`dev` parses (the file still runs) and changes nothing that
        // this struct can express, because the mount flags are OR-ed in unconditionally downstream.
        let weak = one("/run:suid,dev");
        assert_eq!(
            weak,
            kern_isolation::TmpfsMount {
                path: "/run".into(),
                ..Default::default()
            }
        );

        // A mode the kernel could not parse is refused at the flag, not at mount time.
        for bad in ["mode=9999", "mode=", "mode=0o755", "mode=12345"] {
            assert!(
                parse_tmpfs(&[format!("/run:{bad}")]).is_err(),
                "{bad} must be refused"
            );
        }
        // Positive control: the octal forms a compose file actually writes are accepted.
        for good in ["1777", "0755", "755", "0"] {
            assert!(
                parse_tmpfs(&[format!("/run:mode={good}")]).is_ok(),
                "{good}"
            );
        }
    }

    #[test]
    fn tmpfs_parse_and_blocked_mounts() {
        assert_eq!(
            parse_tmpfs(&["/scratch:64M".into()]).unwrap(),
            vec![kern_isolation::TmpfsMount {
                path: "/scratch".to_string(),
                size: "64m".to_string(),
                ..Default::default()
            }]
        );
        // No size → empty (kernel default), and every other setting at kern's default.
        assert_eq!(
            parse_tmpfs(&["/cache".into()]).unwrap(),
            vec![kern_isolation::TmpfsMount {
                path: "/cache".to_string(),
                ..Default::default()
            }]
        );
        // Hardened mounts and their subpaths are refused; so are relative/`..` paths and bad sizes.
        for bad in [
            "/proc",
            "/sys/kernel",
            "/dev",
            "/dev/shm",
            "relative",
            "/a/../b",
            "/x:huge",
        ] {
            assert!(
                parse_tmpfs(&[bad.to_string()]).is_err(),
                "should reject {bad:?}"
            );
        }
    }

    #[test]
    fn user_parse() {
        assert_eq!(parse_user(None).unwrap(), None);
        assert_eq!(parse_user(Some("1000")).unwrap(), Some((1000, 1000)));
        assert_eq!(parse_user(Some("1000:2000")).unwrap(), Some((1000, 2000)));
        for bad in ["alice", "1000:bob", ":5", "1000:"] {
            assert!(parse_user(Some(bad)).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn tag_ref_cannot_escape_the_cache() {
        // `tag`'s path safety rests entirely on `sanitize_ref`: a traversal ref must map to a key with
        // no `/` and no `..`, so `cache.join(key)` can never land outside the cache. Lock that here so a
        // future edit to sanitize_ref can't silently reopen a `tag ../../etc/x` escape.
        for evil in [
            "../../etc/passwd",
            "/etc/shadow",
            "a/../../b",
            "..",
            ".",
            "foo:../bar",
        ] {
            let key = sanitize_ref(evil);
            assert!(
                !key.contains('/'),
                "key for {evil:?} has a separator: {key}"
            );
            assert!(!key.contains(".."), "key for {evil:?} has `..`: {key}");
            // The join stays inside the cache root (no parent-dir component escapes it).
            let joined = std::path::Path::new("/cache/kern").join(&key);
            assert!(
                joined.starts_with("/cache/kern"),
                "{evil:?} → {joined:?} escaped the cache"
            );
        }
    }

    /// `Contents` IS NOT `Entry`, and the difference is the whole reason [`Extract`] is an enum.
    ///
    /// Seeding a named volume mounted at `/app` must put the image's files AT THE ROOT of the
    /// volume: the volume IS `/app`, so a nested `app/` is the content delivered one level too deep
    /// and the service finds nothing where its files should be. MEASURED as exactly that bug with a
    /// real two-layer image - `ls /app/conf` inside the box returned `conf` - before this arm
    /// existed.
    ///
    /// ASSERTED AT THE COPIER, not at `merged_view_extract`. That function REFUSES TO FORK in a
    /// multi-threaded process, so a unit test can never reach it: a first version of this test
    /// called it and reported a skip whose stated reason ("no unprivileged overlay") was not the
    /// real one. `copy_confined_tree` is where the layout is decided, it needs no fork and no
    /// privilege, and `dst_name` is the whole difference between the two arms.
    #[test]
    fn the_copier_places_a_directory_by_name_or_its_entries_bare() {
        use std::os::unix::io::AsRawFd;
        let pid = std::process::id();
        let src = std::env::temp_dir().join(format!("kern-ccsrc-{pid}"));
        let (out_e, out_c) = (
            std::env::temp_dir().join(format!("kern-ccoute-{pid}")),
            std::env::temp_dir().join(format!("kern-ccoutc-{pid}")),
        );
        for d in [&src, &out_e, &out_c] {
            let _ = std::fs::remove_dir_all(d);
        }
        std::fs::create_dir_all(src.join("app/sub")).unwrap();
        std::fs::write(src.join("app/top.txt"), b"t").unwrap();
        std::fs::write(src.join("app/sub/deep.txt"), b"d").unwrap();
        std::fs::hard_link(src.join("app/top.txt"), src.join("app/sub/again.txt")).unwrap();
        std::os::unix::fs::symlink("top.txt", src.join("app/link")).unwrap();
        // SAFETY: a NUL-terminated path and two times that outlive the call.
        let old = |p: &std::path::Path| unsafe {
            let c = cstring(&p.to_string_lossy()).unwrap();
            let t = [libc::timespec {
                tv_sec: 1_000_000,
                tv_nsec: 0,
            }; 2];
            libc::utimensat(
                libc::AT_FDCWD,
                c.as_ptr(),
                t.as_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        assert_eq!(
            (old(&src.join("app/link")), old(&src.join("app/sub"))),
            (0, 0)
        );
        std::fs::create_dir_all(&out_e).unwrap();
        std::fs::create_dir_all(&out_c).unwrap();

        let root = std::fs::File::open(&src).unwrap();
        let de = std::fs::File::open(&out_e).unwrap();
        let dc = std::fs::File::open(&out_c).unwrap();
        // SAFETY: three live directory descriptors owned by this test for the duration of the calls.
        let (ce, cc) = unsafe {
            (
                copy_confined_tree(
                    root.as_raw_fd(),
                    "app",
                    de.as_raw_fd(),
                    Some("app"),
                    0,
                    &mut HardLinks::new(de.as_raw_fd(), "app", Some("app")),
                ),
                copy_confined_tree(
                    root.as_raw_fd(),
                    "app",
                    dc.as_raw_fd(),
                    None,
                    0,
                    &mut HardLinks::new(dc.as_raw_fd(), "app", None),
                ),
            )
        };
        assert_eq!((ce, cc), (0, 0), "both copies must succeed");

        // `Entry` (`dst_name = Some(basename)`): the directory itself arrives.
        assert!(out_e.join("app/top.txt").exists(), "Entry keeps `app/`");
        assert!(!out_e.join("top.txt").exists(), "Entry does NOT flatten");
        // `Contents` (`dst_name = None`): the entries arrive, the directory does not.
        assert!(out_c.join("top.txt").exists(), "Contents flattens");
        assert!(!out_c.join("app").exists(), "Contents drops the directory");
        // And it is still a RECURSIVE copy: a flattening that stopped at the first level would
        // deliver a volume missing every subdirectory the image put there.
        assert!(
            out_c.join("sub/deep.txt").exists(),
            "Contents must still descend"
        );
        // A file with two names is one file with two names there too, and a link and a directory
        // keep their own time.
        for app in [out_e.join("app"), out_c.clone()] {
            use std::os::unix::fs::MetadataExt;
            let of = |n: &str| std::fs::symlink_metadata(app.join(n)).unwrap();
            assert_eq!(of("top.txt").ino(), of("sub/again.txt").ino(), "{app:?}");
            assert_ne!(of("top.txt").ino(), of("sub/deep.txt").ino(), "{app:?}");
            assert_eq!(
                (of("link").mtime(), of("sub").mtime()),
                (1_000_000, 1_000_000)
            );
        }

        for d in [&src, &out_e, &out_c] {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    #[test]
    fn copy_from_stage_cannot_escape_the_source_stage() {
        // The `COPY --from` security guard: a source that resolves (via `..` or a planted symlink)
        // OUTSIDE the source stage's rootfs must be rejected, exactly like a hostile context COPY. We
        // build a fake stage rootfs with a symlink to `/` and confirm a copy THROUGH it is refused.
        let stage = std::env::temp_dir().join(format!("kern-fromtest-{}", std::process::id()));
        let dest = std::env::temp_dir().join(format!("kern-fromdest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&stage);
        let _ = std::fs::remove_dir_all(&dest);
        std::fs::create_dir_all(stage.join("etc")).unwrap();
        std::fs::create_dir_all(&dest).unwrap();
        std::fs::write(stage.join("etc/ok.txt"), b"in-stage").unwrap();
        // A legit in-stage copy succeeds.
        assert!(copy_from_stage_rootfs(&stage, "/etc/ok.txt", &dest).is_ok());
        assert!(dest.join("ok.txt").exists());
        // A `..` escape and a symlink-to-root escape are both refused (canonicalize + starts_with).
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/", stage.join("rootlink")).unwrap();
            let via_symlink = copy_from_stage_rootfs(&stage, "/rootlink/etc/hostname", &dest);
            assert!(
                via_symlink.is_err(),
                "a symlink-to-/ in the stage must not let a COPY --from escape"
            );
        }
        let via_dotdot = copy_from_stage_rootfs(&stage, "/etc/../../../../etc/passwd", &dest);
        assert!(via_dotdot.is_err(), "a `..` escape must be refused");
        let _ = std::fs::remove_dir_all(&stage);
        let _ = std::fs::remove_dir_all(&dest);
    }

    #[test]
    #[cfg(unix)]
    fn copy_from_stage_preserves_inner_symlinks_no_follow() {
        // The double-copy escape class (later pass 2a): copying a DIR out of a stage that CONTAINS an
        // absolute symlink to a host file must PRESERVE the symlink (cp -a no-follow), never dereference
        // it and copy the host file's bytes at build time. The symlink resolves only later, inside the
        // box, against the box's own rootfs - so a `→ /etc/passwd` reads the box's passwd, not the host's.
        let stage = std::env::temp_dir().join(format!("kern-sym-{}", std::process::id()));
        let dest = std::env::temp_dir().join(format!("kern-symdst-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&stage);
        let _ = std::fs::remove_dir_all(&dest);
        std::fs::create_dir_all(stage.join("app")).unwrap();
        std::fs::create_dir_all(&dest).unwrap();
        std::fs::write(stage.join("app/real.txt"), b"real").unwrap();
        std::os::unix::fs::symlink("/etc/passwd", stage.join("app/evil")).unwrap();
        // Copy the whole `app` dir out - succeeds, and `evil` arrives as a SYMLINK, not the host file.
        assert!(copy_from_stage_rootfs(&stage, "/app", &dest).is_ok());
        let copied = dest.join("app/evil");
        let meta = std::fs::symlink_metadata(&copied).expect("evil should exist");
        assert!(
            meta.file_type().is_symlink(),
            "the inner symlink must be preserved as a symlink, not dereferenced to the host file"
        );
        assert_eq!(
            std::fs::read_link(&copied).unwrap(),
            std::path::Path::new("/etc/passwd"),
            "the symlink target must be verbatim, resolved only inside the box at run"
        );
        let _ = std::fs::remove_dir_all(&stage);
        let _ = std::fs::remove_dir_all(&dest);
    }

    #[test]
    #[cfg(unix)]
    fn copy_from_stage_preserves_relative_symlink_no_host_read() {
        // Later pass 2a residual vector: a RELATIVE symlink inside a copied dir whose target ESCAPES the
        // stage rootfs (many `..` → a host file). It must arrive as a verbatim symlink, its host target
        // NEVER read at build time (canary check), and stay dangling once inside the box. This is the
        // one case the absolute-symlink test didn't exercise; `cp -a` is no-follow so it's preserved.
        let stage = std::env::temp_dir().join(format!("kern-rel-{}", std::process::id()));
        let dest = std::env::temp_dir().join(format!("kern-reldst-{}", std::process::id()));
        let canary = std::env::temp_dir().join(format!("kern-rel-canary-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&stage);
        let _ = std::fs::remove_dir_all(&dest);
        std::fs::create_dir_all(stage.join("sub")).unwrap();
        std::fs::create_dir_all(&dest).unwrap();
        std::fs::write(&canary, b"HOST-SECRET-DO-NOT-LEAK").unwrap();
        // A relative symlink with enough `..` to reach the canary if it were ever followed.
        let rel_target = format!("../../../../../../../../..{}", canary.display());
        std::os::unix::fs::symlink(&rel_target, stage.join("sub/rellink")).unwrap();
        assert!(copy_from_stage_rootfs(&stage, "/sub", &dest).is_ok());
        let copied = dest.join("sub/rellink");
        let meta = std::fs::symlink_metadata(&copied).expect("rellink should exist");
        assert!(
            meta.file_type().is_symlink(),
            "the relative symlink must be preserved, not dereferenced"
        );
        // The link target is verbatim (relative), and the canary's CONTENT never entered the copy tree.
        assert_eq!(
            std::fs::read_link(&copied).unwrap().to_string_lossy(),
            rel_target
        );
        // Walk the whole copied tree: no file may contain the host secret's bytes (nothing dereferenced).
        fn contains_secret(p: &std::path::Path) -> bool {
            if let Ok(rd) = std::fs::read_dir(p) {
                for e in rd.flatten() {
                    let ep = e.path();
                    let ft = match std::fs::symlink_metadata(&ep) {
                        Ok(m) => m.file_type(),
                        Err(_) => continue,
                    };
                    if ft.is_symlink() {
                        continue; // never follow - the whole point
                    } else if ft.is_dir() {
                        if contains_secret(&ep) {
                            return true;
                        }
                    } else if let Ok(b) = std::fs::read(&ep) {
                        if b.windows(11).any(|w| w == b"HOST-SECRET") {
                            return true;
                        }
                    }
                }
            }
            false
        }
        assert!(
            !contains_secret(&dest),
            "the host canary's bytes must NEVER appear in the copied tree (no build-time deref)"
        );
        let _ = std::fs::remove_dir_all(&stage);
        let _ = std::fs::remove_dir_all(&dest);
        let _ = std::fs::remove_file(&canary);
    }
}

#[cfg(test)]
mod scratch_tests {
    use crate::commands::{fs_magic_of, OVERLAYFS_SUPER_MAGIC};

    /// Is `/tmp` an overlay mount, according to a channel `fs_magic_of` does not use?
    ///
    /// `/proc/mounts` is parsed rather than `statfs`, because the assertion below is ABOUT what
    /// `statfs` reports: gating it on `fs_magic_of`'s own answer would let a version that always
    /// returned `OVERLAYFS_SUPER_MAGIC` disarm the test that would have caught it.
    ///
    /// The mount that GOVERNS `/tmp` is the longest mount point that is a path-prefix of it, not a
    /// line whose point is literally `/tmp`. Matching the literal was wrong and a container said so:
    /// under Docker `/tmp` is not its own mount, it is part of the overlay mounted at `/`, so the
    /// literal match found nothing, called it "not an overlay", and disagreed with a `statfs` that
    /// correctly said it was. Ties go to the LAST line, since a later mount on the same point shadows
    /// an earlier one.
    fn proc_mounts_call_tmp_an_overlay() -> bool {
        let governs = |point: &str| {
            point == "/" || std::path::Path::new("/tmp").starts_with(std::path::Path::new(point))
        };
        std::fs::read_to_string("/proc/mounts")
            .unwrap_or_default()
            .lines()
            .filter_map(|l| {
                let mut f = l.split_whitespace().skip(1);
                let (point, fstype) = (f.next()?, f.next()?);
                governs(point).then_some((point.len(), fstype))
            })
            .enumerate()
            .max_by_key(|(i, (len, _))| (*len, *i))
            .is_some_and(|(_, (_, fstype))| fstype == "overlay")
    }

    #[test]
    fn fs_magic_probes_the_deepest_existing_ancestor() {
        // /tmp exists → Some(magic). Whether it reads as overlayfs is not a constant: it is false on
        // a dev host and TRUE in a container that overlays /tmp, where this test used to fail with
        // "/tmp must not read as overlayfs on a host". So assert that `statfs` AGREES WITH
        // `/proc/mounts` instead of asserting one fixed answer - which pins `fs_magic_of` harder than
        // the original did, in both environments, and skips in neither.
        let m = fs_magic_of(std::path::Path::new("/tmp")).expect("statfs /tmp");
        assert_eq!(
            m == OVERLAYFS_SUPER_MAGIC,
            proc_mounts_call_tmp_an_overlay(),
            "fs_magic_of and /proc/mounts disagree about whether /tmp is an overlay"
        );
        // A path that does not exist yet resolves via its ancestors (same magic as /tmp itself).
        let ghost = std::path::Path::new("/tmp/kern-test-does-not-exist-xyz/scratch/deeper");
        assert_eq!(fs_magic_of(ghost), Some(m));
    }
}

#[cfg(test)]
mod glob_tests {
    use crate::commands::rootfs::copy_sources;
    use crate::commands::{glob_expand_ctx, glob_match_component, has_glob_meta};

    fn m(p: &str, n: &str) -> bool {
        glob_match_component(p.as_bytes(), n.as_bytes())
    }

    #[test]
    fn glob_component_matcher() {
        assert!(m("*.txt", "a.txt") && m("*.txt", "f.txt") && !m("*.txt", "a.md"));
        assert!(m("?.txt", "a.txt") && !m("?.txt", "ab.txt"));
        assert!(m("[fg].txt", "f.txt") && m("[fg].txt", "g.txt") && !m("[fg].txt", "h.txt"));
        assert!(m("[!f].txt", "g.txt") && !m("[!f].txt", "f.txt"));
        assert!(m("[a-z]1", "b1") && !m("[a-z]1", "B1"));
        assert!(m("*", "anything.at.all") && m("abc", "abc") && !m("abc", "abd"));
        // `*` does not span a component (matcher is per-component), and matches an empty run.
        assert!(m("a*", "a") && m("*z", "z"));
        assert!(has_glob_meta("*.txt") && has_glob_meta("a?b") && !has_glob_meta("plain.txt"));
    }

    #[test]
    fn expand_against_a_context() {
        let dir = std::env::temp_dir().join(format!("kern-glob-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("d")).unwrap();
        for f in ["f.txt", "g.txt", "h.md"] {
            std::fs::write(dir.join(f), b"x").unwrap();
        }
        std::fs::write(dir.join("d/a.txt"), b"x").unwrap();
        let mut got = glob_expand_ctx(&dir, "*.txt", false);
        got.sort();
        assert_eq!(got, vec!["f.txt".to_string(), "g.txt".to_string()]);
        assert_eq!(
            glob_expand_ctx(&dir, "d/*.txt", false),
            vec!["d/a.txt".to_string()]
        );
        // A plain name is taken as it is. A pattern of nothing is an error only when the COPY has nothing else.
        let of = |srcs: &[&str]| {
            let srcs: Vec<String> = srcs.iter().map(|s| s.to_string()).collect();
            copy_sources(&dir, &srcs, &Default::default(), None)
        };
        assert_eq!(of(&["f.txt"]).unwrap(), ["f.txt"]);
        assert_eq!(of(&["f.txt", "*.zzz"]).unwrap(), ["f.txt"]);
        assert_eq!(of(&["*.zzz", "h.*"]).unwrap(), ["h.md"]);
        assert!(of(&["*.zzz"]).is_err());
        assert_eq!(glob_expand_ctx(&dir, "**/*.txt", true).len(), 3);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod add_url_tests {
    use crate::commands::{add_url_basename, apply_chmod};
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn apply_chmod_sets_the_mode_and_rejects_garbage() {
        let dir = std::env::temp_dir().join(format!("kern-chmod-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let f = dir.join("f");
        std::fs::write(&f, b"x").unwrap();
        // None → leave as-is (no error).
        assert!(apply_chmod(&f, None).is_ok());
        // Octal forms: 755, 0755, 0o755 all → rwxr-xr-x (0o755).
        for m in ["755", "0755", "0o755"] {
            apply_chmod(&f, Some(m)).unwrap();
            assert_eq!(
                std::fs::metadata(&f).unwrap().permissions().mode() & 0o777,
                0o755,
                "mode {m}"
            );
        }
        apply_chmod(&f, Some("644")).unwrap();
        assert_eq!(
            std::fs::metadata(&f).unwrap().permissions().mode() & 0o777,
            0o644
        );
        for (m, want) in [("+x", 0o755), ("u=rwX,go=rX", 0o755), ("go=,u-x", 0o600)] {
            apply_chmod(&f, Some(m)).unwrap();
            let is = std::fs::metadata(&f).unwrap().permissions().mode() & 0o7777;
            assert_eq!(is, want, "mode {m}");
        }
        for m in ["", "+q", "x+r", "u=rwx,", "+644", "77777", "-"] {
            assert_eq!(apply_chmod(&f, Some(m)).is_ok(), m == "-", "mode {m}");
        }
        // Neither digits nor what `chmod` takes: a clear error, not a silent no-op.
        assert!(apply_chmod(&f, Some("rwx")).is_err());
        assert!(apply_chmod(&f, Some("999")).is_err()); // 9 isn't an octal digit
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn add_url_basename_is_a_safe_filename() {
        // Normal cases: the last path segment, query/fragment stripped.
        assert_eq!(
            add_url_basename("https://x.io/dl/tool-1.2.3.tar.gz"),
            "tool-1.2.3.tar.gz"
        );
        assert_eq!(add_url_basename("https://x.io/f?token=abc"), "f");
        assert_eq!(add_url_basename("https://x.io/f#frag"), "f");
        // Traversal / degenerate segments must NOT escape the scratch dir → fixed safe name.
        assert_eq!(add_url_basename("https://x.io/.."), "download");
        assert_eq!(add_url_basename("https://x.io/."), "download");
        assert_eq!(add_url_basename("https://x.io/"), "download");
        // A bare host with no path segment yields the host as a (harmless, non-escaping) name.
        assert_eq!(add_url_basename("https://x.io"), "x.io");
        // A separator or NUL smuggled into the last segment (defensive) → safe name.
        assert_eq!(add_url_basename("https://x.io/a\\b"), "download");
        assert_eq!(add_url_basename("https://x.io/a\0b"), "download");
    }
}

#[cfg(test)]
mod save_tag_tests {
    use crate::commands::*;

    #[test]
    fn ensure_repo_tag_appends_latest_only_when_untagged() {
        // a bare repo → :latest (so `docker load` doesn't reject "invalid tag")
        assert_eq!(ensure_repo_tag("alpine"), "alpine:latest");
        assert_eq!(ensure_repo_tag("library/nginx"), "library/nginx:latest");
        // an explicit tag is preserved
        assert_eq!(ensure_repo_tag("alpine:3.19"), "alpine:3.19");
        // a registry PORT is not a tag (it's before the last '/')
        assert_eq!(
            ensure_repo_tag("localhost:5000/app"),
            "localhost:5000/app:latest"
        );
        assert_eq!(
            ensure_repo_tag("localhost:5000/app:v2"),
            "localhost:5000/app:v2"
        );
    }
}

#[cfg(test)]
mod image_cache_total_tests {
    use crate::commands::*;
    /// A FILE NAMED `...ok` HAS THE FILE STEM `..`, so `cache.join(stem)` is the cache's PARENT.
    /// `remove_image` has refused such a stem as a delete target for a long time; the listing did
    /// not, so `kern images` showed it as a row and charged the total with whatever sits beside the
    /// cache. Measured before the guard: a 3 MB file in the parent directory was counted.
    #[test]
    fn a_sentinel_whose_stem_escapes_the_cache_is_not_listed_or_sized() {
        let base = std::env::temp_dir().join(format!("kern-esc-{}", std::process::id()));
        let _ = force_remove_dir_all(&base);
        let cache = base.join("cache");
        std::fs::create_dir_all(cache.join("L")).unwrap();
        std::fs::create_dir_all(base.join("neighbour")).unwrap();
        std::fs::write(base.join("neighbour").join("big"), vec![0u8; 3_000_000]).unwrap();
        std::fs::write(cache.join("...ok"), b"harmless").unwrap();

        let (listing, total) = image_entries_in(&cache, crate::listing::Detail::Read);
        assert!(
            listing.records.is_empty(),
            "a stem that leaves the cache was listed as an image: {:?}",
            listing.records.iter().map(|e| &e.name).collect::<Vec<_>>()
        );
        assert_eq!(
            total, 0,
            "the parent directory was walked into the total: {total} bytes"
        );
        let _ = force_remove_dir_all(&base);
    }

    /// A cache holding `stems`, each a layered image whose manifest names `layers` in `L/`. Every
    /// layer dir is written once with `bytes` bytes, so a layer named by two images is ONE dir on
    /// disk, which is the situation the total exists to get right.
    fn layered(cache: &std::path::Path, stem: &str, refname: &str, layers: &[(&str, usize)]) {
        std::fs::write(cache.join(format!("{stem}.ok")), refname).unwrap();
        let mut manifest = String::from("base-ref\n"); // line 0 is the base ref, not a key
        for (key, bytes) in layers {
            manifest.push_str(key);
            manifest.push('\n');
            let d = cache.join("L").join(key);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("blob"), vec![0u8; *bytes]).unwrap();
        }
        std::fs::write(cache.join(format!("{stem}.layers")), manifest).unwrap();
    }

    /// THE CLAIM THE LINE MAKES. Two images over one shared base: the rows charge the base to both,
    /// because that is what each image costs you, and the total must charge it once, because that
    /// is what the disk holds. Adding the column up would have printed a cache larger than the
    /// directory it describes, which is the failure this test exists to prevent.
    #[test]
    fn a_layer_two_images_share_is_counted_once_in_the_total() {
        let cache = std::env::temp_dir().join(format!("kern-total-shared-{}", std::process::id()));
        let _ = force_remove_dir_all(&cache);
        std::fs::create_dir_all(cache.join("L")).unwrap();
        // 4 KiB of shared base, 1 KiB private to each: on disk that is 4 + 1 + 1 = 6 KiB.
        layered(&cache, "a-0000", "a:1", &[("base", 4096), ("onlya", 1024)]);
        layered(&cache, "b-0000", "b:1", &[("base", 4096), ("onlyb", 1024)]);

        let (listing, total) = image_entries_in(&cache, crate::listing::Detail::Read);
        assert_eq!(listing.records.len(), 2, "both images must be listed");
        let rows: u64 = listing.records.iter().map(|e| e.size).sum();

        // The rows are right to double-count: each image really does need the base to run.
        assert!(
            rows >= 10240,
            "each row must carry its whole cost, got {rows} over the two rows"
        );
        // And the total is right not to. The dirs also cost their own inodes, so this is a window
        // around 6 KiB rather than an equality: what matters is that it is nowhere near the 10 KiB
        // the column adds up to.
        assert!(
            (6144..8192).contains(&total),
            "the shared base was counted twice: total {total}, rows {rows}"
        );
        assert!(
            total < rows,
            "a total that is not below the column sum has not deduplicated anything"
        );
        let _ = force_remove_dir_all(&cache);
    }

    /// A layer a manifest names and the disk does not have is not bytes. It makes the image
    /// `dangling`, and charging the cache for it would put a number in front of a reader that no
    /// `du` could ever agree with.
    #[test]
    fn a_missing_layer_adds_nothing_to_the_total() {
        let cache = std::env::temp_dir().join(format!("kern-total-missing-{}", std::process::id()));
        let _ = force_remove_dir_all(&cache);
        std::fs::create_dir_all(cache.join("L")).unwrap();
        layered(&cache, "c-0000", "c:1", &[("gone", 2048)]);
        let _ = force_remove_dir_all(&cache.join("L").join("gone"));

        let (listing, total) = image_entries_in(&cache, crate::listing::Detail::Read);
        assert!(
            listing.records.iter().all(|e| e.dangling),
            "an image whose only layer is gone must read dangling"
        );
        assert_eq!(total, 0, "bytes that are not on disk were counted");
        let _ = force_remove_dir_all(&cache);
    }
}

mod image_rm_tests {
    use crate::commands::*;

    // Build a fake pulled-image entry in `cache`: a `<stem>.ok` sentinel (content = ref) + a `<stem>/`
    // payload dir with one file of `bytes` bytes.
    fn fake_image(cache: &std::path::Path, stem: &str, refname: &str, bytes: usize) {
        std::fs::write(cache.join(format!("{stem}.ok")), refname).unwrap();
        let dir = cache.join(stem);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("blob"), vec![0u8; bytes]).unwrap();
    }

    /// A layer can carry a directory with no owner write bit (`dr-xr-xr-x` is ordinary in
    /// Fedora-based images). Unlinking a file needs write on its PARENT, so a plain `remove_dir_all`
    /// stops at the first one and leaves the rest on disk while `rmi` reports the size it measured
    /// beforehand. Measured on `quay.io/podman/stable`: "freed 600.5M", **456 MB still there**.
    /// On an SD-card board that is the difference between a full disk and an empty one.
    #[test]
    fn a_read_only_directory_does_not_survive_the_delete() {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!("kern-ro-rm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let deep = base.join("a/bloccata/dentro");
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::write(deep.join("file"), b"x").unwrap();
        // Take the write bit off the directory that HOLDS the file, which is what blocks the unlink.
        let ro = base.join("a/bloccata");
        let mut p = std::fs::metadata(&ro).unwrap().permissions();
        p.set_mode(0o555);
        std::fs::set_permissions(&ro, p).unwrap();
        // The plain call is expected to fail here - that is the bug being pinned. Not as root, where
        // `CAP_DAC_OVERRIDE` ignores the write bit this fixture removes; see
        // `permission_bits_block_unlink`. The forced removal below is asserted either way.
        if crate::commands::tests::permission_bits_block_unlink() {
            assert!(
                std::fs::remove_dir_all(&base).is_err(),
                "fixture is wrong: the plain remove succeeded, so it proves nothing"
            );
        } else {
            eprintln!(
                "SKIP(partial): running as root, so the 0o555 directory does not block the unlink \
                 and the fixture cannot pin the bug; the forced removal is still asserted"
            );
        }
        let _ = force_remove_dir_all(&base); // a test fixture: a leftover is not a test failure
        assert!(
            !base.exists(),
            "the tree survived the delete: rmi would report bytes it never freed"
        );
    }

    #[test]
    fn rmi_removes_only_the_named_image_and_reports_freed() {
        // Process-global env (XDG_CACHE_HOME) - serialize with every other env-mutating test.
        let _g = crate::env_guard();
        let tmp = std::env::temp_dir().join(format!("kern-rmitest-{}", std::process::id()));
        let cache = tmp.join("kern/images");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&cache).unwrap();
        crate::set_global_env("XDG_CACHE_HOME", &tmp);

        fake_image(&cache, "alpine_3_19-aaaa", "alpine:3.19", 4096);
        fake_image(&cache, "alpine_3_20-bbbb", "alpine:3.20", 4096);

        // Resolve BY REF (as shown in `kern images`) and delete just that one.
        let freed = remove_image(&cache, "alpine:3.19").expect("image should be found by ref");
        assert!(
            freed >= 4096,
            "freed should include the payload dir, got {freed}"
        );
        assert!(
            !cache.join("alpine_3_19-aaaa.ok").exists() && !cache.join("alpine_3_19-aaaa").exists(),
            "the removed image's sentinel and payload are both gone"
        );
        // The OTHER image is untouched (no over-broad sweep).
        assert!(
            cache.join("alpine_3_20-bbbb.ok").exists() && cache.join("alpine_3_20-bbbb").is_dir(),
            "an unrelated image must survive a targeted rmi"
        );
        // Also resolvable BY STEM, and a miss returns None (→ "no such image", never a silent success).
        assert!(
            remove_image(&cache, "alpine_3_20-bbbb").is_some(),
            "stem resolves too"
        );
        assert!(remove_image(&cache, "ghost:1").is_none(), "a miss is None");

        crate::unset_global_env("XDG_CACHE_HOME");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn rmi_rejects_a_planted_dotdot_stem_and_cannot_escape_the_cache() {
        // A file literally named `...ok` has file_stem() == ".."; unchecked, cache.join("..") would let
        // a `remove_dir_all` wipe the cache's PARENT. `is_safe_stem` must reject it - a delete never
        // escapes the images dir, whatever a planted sentinel is named.
        let _g = crate::env_guard();
        let tmp = std::env::temp_dir().join(format!("kern-rmiesc-{}", std::process::id()));
        let cache = tmp.join("kern/images");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&cache).unwrap();
        // A canary living in the cache's PARENT (`kern/`) - it must survive no matter what.
        let canary = tmp.join("kern/CANARY");
        std::fs::write(&canary, b"do-not-delete").unwrap();
        // Plant the hostile sentinel: `...ok` (stem "..") with an arbitrary ref content.
        std::fs::write(cache.join("...ok"), "evil:1").unwrap();

        assert!(is_safe_stem("alpine_3_19-aaaa"));
        assert!(!is_safe_stem("..") && !is_safe_stem(".") && !is_safe_stem(""));
        // Neither the stem `..` nor the ref content can resolve to a deletion.
        assert!(
            remove_image(&cache, "..").is_none(),
            "a `..` stem is never a target"
        );
        assert!(
            remove_image(&cache, "evil:1").is_none(),
            "a planted sentinel's ref is inert"
        );
        assert!(canary.exists(), "the cache-parent canary must be untouched");
        assert!(cache.exists(), "the cache dir itself must be untouched");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn rmi_removes_the_base_and_image_sidecars_too() {
        // rmi must delete ALL sidecar forms (via the shared drop_image_artifacts) - a leaked `.base`
        // would otherwise misclassify a later same-name pull.
        let _g = crate::env_guard();
        let tmp = std::env::temp_dir().join(format!("kern-rmiside-{}", std::process::id()));
        let cache = tmp.join("kern/images");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&cache).unwrap();
        crate::set_global_env("XDG_CACHE_HOME", &tmp);

        let stem = "myapp-cccc";
        std::fs::write(cache.join(format!("{stem}.ok")), "myapp:latest").unwrap();
        std::fs::write(cache.join(format!("{stem}.base")), "alpine").unwrap();
        std::fs::write(cache.join(format!("{stem}.image")), "{}").unwrap();
        std::fs::create_dir_all(cache.join(format!("{stem}.diff"))).unwrap();

        assert!(remove_image(&cache, "myapp:latest").is_some());
        for suffix in [".ok", ".base", ".image", ".diff"] {
            assert!(
                !cache.join(format!("{stem}{suffix}")).exists(),
                "rmi must remove the {suffix} sidecar"
            );
        }

        crate::unset_global_env("XDG_CACHE_HOME");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn rmi_never_follows_a_symlinked_payload_dir() {
        // If the payload `<stem>/` is a SYMLINK to a dir outside the cache, deleting the image must NOT
        // reach through it - remove_dir_all unlinks the symlink, never the target's contents.
        use std::os::unix::fs::symlink;
        let _g = crate::env_guard();
        let tmp = std::env::temp_dir().join(format!("kern-rmisym-{}", std::process::id()));
        let cache = tmp.join("kern/images");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&cache).unwrap();
        // A victim dir OUTSIDE the cache with a canary the delete must never touch.
        let victim = tmp.join("victim");
        std::fs::create_dir_all(&victim).unwrap();
        std::fs::write(victim.join("keep"), b"precious").unwrap();
        // Plant an image whose payload dir is a symlink to the victim.
        let stem = "evil-dddd";
        std::fs::write(cache.join(format!("{stem}.ok")), "evil:latest").unwrap();
        symlink(&victim, cache.join(stem)).unwrap();

        assert!(
            remove_image(&cache, "evil:latest").is_some(),
            "the sentinel resolves"
        );
        assert!(
            !cache.join(format!("{stem}.ok")).exists(),
            "the .ok sentinel is removed"
        );
        // The crucial invariant: the symlink TARGET (outside the cache) is untouched.
        assert!(
            victim.join("keep").exists(),
            "a symlinked payload's target must survive rmi"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn rmi_keeps_a_layer_still_referenced_by_another_image() {
        // A shared L/ layer named by TWO images' manifests must survive rmi of the first, and only be
        // reclaimed once its last referrer is removed - the fail-closed sweep, end to end.
        let _g = crate::env_guard();
        let tmp = std::env::temp_dir().join(format!("kern-rmilayer-{}", std::process::id()));
        let cache = tmp.join("kern/images");
        let lc = cache.join("L");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&lc).unwrap();
        crate::set_global_env("XDG_CACHE_HOME", &tmp);

        let key = "0123456789abcdef0123456789abcdef"; // 32 hex
        std::fs::create_dir_all(lc.join(key)).unwrap();
        std::fs::write(lc.join(key).join("blob"), vec![0u8; 2048]).unwrap();
        for (stem, refn) in [("app1-1111", "app1:latest"), ("app2-2222", "app2:latest")] {
            std::fs::write(cache.join(format!("{stem}.ok")), refn).unwrap();
            std::fs::write(
                cache.join(format!("{stem}.layers")),
                format!("base\n{key}\n"),
            )
            .unwrap();
        }

        // THE NUMBER IS PART OF THE ANSWER, and this test used to check only the layer's survival.
        // `kern rmi` prints "freed N" from this return value, and a caller deciding whether a
        // cleanup was worth it reads that number rather than the directory. Removing the first of
        // two names for one image frees NOTHING - the bytes are still there, referenced by the
        // second - so anything above zero here is the report claiming space that was not reclaimed.
        // With `-t` repeatable, two names for one image is now the ordinary case on every release.
        assert_eq!(
            remove_image(&cache, "app1:latest"),
            Some(0),
            "removing one of two referrers frees no bytes, and must not claim to"
        );
        assert!(
            lc.join(key).is_dir(),
            "a layer still referenced by another image must survive rmi"
        );
        assert_eq!(
            remove_image(&cache, "app2:latest"),
            Some(2048),
            "the last referrer's removal frees the layer, and reports exactly its size"
        );
        assert!(
            !lc.join(key).exists(),
            "an orphaned layer is reclaimed once its last referrer is gone"
        );

        crate::unset_global_env("XDG_CACHE_HOME");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// `down -v` MUST REMOVE A VOLUME A SERVICE WROTE TO, and it could not remove the common one.
    ///
    /// A volume carries the ownership of whatever wrote it, which rootless means a SUBUID: a
    /// `postgres:17` service writes its data directory as uid 999 inside the box, 100998 on the
    /// host, and an unprivileged caller cannot unlink inside a directory that uid owns.
    /// `kern volume rm` has used the id-mapped remover for exactly this reason, in a comment naming
    /// exactly this case, since before `down -v` existed - and `down -v` used plain `remove_dir_all`.
    /// Two removers, one rule, and the one on the path everybody uses had drifted.
    ///
    /// MEASURED on a ten-service stack: `compose down -v` answered `removing volume
    /// '<project>_postgres_data': Permission denied (os error 13)` and the `?` ended the loop, so the
    /// three volumes AFTER it survived too. `reset.sh` reported a reset that had removed nothing and
    /// the next `up` reused the old database.
    ///
    /// REPRODUCED WITHOUT A SUBUID, because a test cannot map one: a directory with mode `000` is
    /// unreadable to its own owner and defeats `remove_dir_all` at the same syscall for the same
    /// reason. The removal this asserts is the one that survives both.
    #[test]
    fn down_v_removes_a_volume_whose_contents_the_caller_cannot_unlink() {
        let _g = crate::env_guard();
        let tmp = std::env::temp_dir().join(format!("kern-downv-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        crate::set_global_env("XDG_DATA_HOME", &tmp);
        let vols = crate::volume::volumes_dir();
        std::fs::create_dir_all(&vols).unwrap();

        // Two volumes of one project: the first is the unremovable one, the second proves the loop
        // does not stop at it. Named so `<project>_` sorts them in that order for the walk below.
        for name in ["proj_a-hard", "proj_b-easy"] {
            let d = vols.join(name).join("data");
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("f"), b"x").unwrap();
        }
        let hard = vols.join("proj_a-hard").join("data");
        // Mode 000: the owner cannot traverse it either, which is what `remove_dir_all` hits.
        std::fs::set_permissions(
            &hard,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o000),
        )
        .unwrap();
        // THE PREMISE IS GATED ON THE EUID, and as root it is not even ATTEMPTED.
        //
        // 🪤 Measured on the VPS, which is root-only: `remove_dir_all` on a mode-000 directory
        // SUCCEEDS for root (`CAP_DAC_OVERRIDE` walks straight through it), while as uid 1000 it
        // fails with `PermissionError`. So this assertion failed there and the test reported itself
        // as proving nothing - which is correct of it, and still a red suite on a legitimate host
        // shape, which trains people to ignore red.
        //
        // ⛔ AND AS ROOT THE CALL CANNOT BE MADE AT ALL: it would SUCCEED, deleting the fixture this
        // test is about, and everything after it would be asserting against an empty directory. Gated,
        // not merely unasserted. The gate is `permission_bits_block_unlink` for the reason written at
        // its definition: the EUID is an independent cause, while probing `remove_dir_all` to decide
        // whether to trust `remove_dir_all` would make the control vacuous.
        if crate::commands::tests::permission_bits_block_unlink() {
            assert!(
                std::fs::remove_dir_all(&hard).is_err(),
                "the premise: a plain remove must fail here, or this test proves nothing"
            );
        } else {
            // Said out loud, like the other two root skips in this file: a run that quietly dropped
            // half a test would be worse than the failure it replaces. What follows is still asserted.
            eprintln!(
                "SKIP(partial): running as root, so a 0o000 directory does not block the unlink and \
                 the positive control cannot be armed; the removal of BOTH volumes is still asserted"
            );
        }

        let svc = |vol: &str| crate::compose::ComposeBox {
            name: format!("box-{vol}"),
            volumes: vec![format!("{vol}:/data")],
            ..Default::default()
        };
        let boxes = [svc("proj_a-hard"), svc("proj_b-easy")];
        let n = remove_project_volumes(&boxes, "proj").expect("both volumes must be removable");
        assert_eq!(n, 2, "the loop must not stop at the one it cannot unlink");
        assert!(!vols.join("proj_a-hard").exists());
        assert!(!vols.join("proj_b-easy").exists());

        crate::unset_global_env("XDG_DATA_HOME");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// `rmi X` MUST NOT CHARGE X FOR SOMEBODY ELSE'S DEBRIS.
    ///
    /// The orphan sweep is cache-wide, because that is the only way to find a layer whose last
    /// referrer has just gone. `remove_image` added everything the sweep reclaimed to the number
    /// `kern rmi` prints as "freed N", so a layer orphaned by an EARLIER removal that nobody had
    /// swept was reported as space this image gave back.
    ///
    /// MEASURED on a working cache before the fix: one image built under two names, `rmi` of the
    /// first printed `freed 140.3M`, `rmi` of the second printed `freed 140.3M` again, and `du` on
    /// the layer store showed it unchanged across both - 280 MB claimed, nothing reclaimed. The
    /// sweep was right to take the debris; the attribution was the defect. With `-t` repeatable,
    /// two names for one image is the ordinary case on every release, so this is now reachable
    /// from a plain build.
    #[test]
    fn rmi_does_not_charge_the_named_image_for_unrelated_orphans() {
        let _g = crate::env_guard();
        let tmp = std::env::temp_dir().join(format!("kern-rmicharge-{}", std::process::id()));
        let cache = tmp.join("kern/images");
        let lc = cache.join("L");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&lc).unwrap();
        crate::set_global_env("XDG_CACHE_HOME", &tmp);

        // MINE: 1 KiB, named by the image about to be removed and by nobody else.
        let mine = "1111111111111111aaaaaaaaaaaaaaaa";
        std::fs::create_dir_all(lc.join(mine)).unwrap();
        std::fs::write(lc.join(mine).join("blob"), vec![0u8; 1024]).unwrap();
        // DEBRIS: 64 KiB, named by no manifest at all - orphaned by some earlier removal.
        let debris = "2222222222222222bbbbbbbbbbbbbbbb";
        std::fs::create_dir_all(lc.join(debris)).unwrap();
        std::fs::write(lc.join(debris).join("blob"), vec![0u8; 65536]).unwrap();

        std::fs::write(cache.join("app-1111.ok"), "app:latest").unwrap();
        std::fs::write(cache.join("app-1111.layers"), format!("base\n{mine}\n")).unwrap();

        let freed = remove_image(&cache, "app:latest").expect("the image exists");
        assert_eq!(
            freed, 1024,
            "only this image's own layer may be charged to it, not the 64 KiB of stray debris"
        );
        // THE DEBRIS IS STILL COLLECTED. Charging is about the sentence, not about the cleanup: a
        // sweep that left orphans behind to keep its arithmetic tidy would trade a wrong number for
        // a leaking cache, which is the worse of the two.
        assert!(
            !lc.join(debris).exists(),
            "an unreferenced layer is still reclaimed, it is simply not billed to this image"
        );
        assert!(
            !lc.join(mine).exists(),
            "this image's own layer is gone too"
        );

        crate::unset_global_env("XDG_CACHE_HOME");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn image_stat_flags_missing_layers_not_empty_builds() {
        // The honesty fix behind `kern images`: image_stat returns (size, dangling) in one pass, and
        // distinguishes a broken image (layers gone → would fail to run) from a legitimately EMPTY build
        // (a present but 0-byte layer → size 0 but NOT dangling).
        let tmp = std::env::temp_dir().join(format!("kern-dangling-{}", std::process::id()));
        let cache = tmp.join("images");
        let lc = cache.join("L");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&lc).unwrap();

        // Present but empty layer → size 0, NOT dangling (a valid empty build).
        std::fs::create_dir_all(lc.join("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")).unwrap();
        std::fs::write(
            cache.join("empty-1.layers"),
            "base\naaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
        )
        .unwrap();
        assert_eq!(
            image_stat(&cache, "empty-1"),
            (0, false),
            "a present (0-byte) layer is a valid empty build: size 0, not dangling"
        );
        // Missing layer → dangling.
        std::fs::write(
            cache.join("broken-2.layers"),
            "base\nbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n",
        )
        .unwrap();
        assert!(
            image_stat(&cache, "broken-2").1,
            "a manifest naming a missing L/ layer is dangling"
        );
        // A flat pulled image (dir present) → never dangling.
        std::fs::create_dir_all(cache.join("pulled-3")).unwrap();
        assert!(
            !image_stat(&cache, "pulled-3").1,
            "a present flat rootfs is intact"
        );
        // A bare sentinel with no payload at all → dangling.
        assert!(
            image_stat(&cache, "orphan-4").1,
            "no flat/diff/layers → nothing to run"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn image_stat_memo_reuses_a_shared_layer_without_changing_the_answer() {
        // A LAYER IS SHARED AND THE SIDECAR IS PER-LAYER, so one listing re-read the same `.size`
        // file once per referring image: 889 reads for 364 layers on a host with 316 images.
        // `image_stat_memo` carries one map across the sweep. The risk of a memo is that it answers
        // for the wrong key, so this asserts the ANSWERS first and the saving second: two images
        // sharing a base plus one private layer each must still report their own totals, and a
        // missing layer must still dangle even after a sibling has populated the map.
        let tmp = std::env::temp_dir().join(format!("kern-memo-{}", std::process::id()));
        let cache = tmp.join("images");
        let lc = cache.join("L");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&lc).unwrap();

        let layer = |key: &str, bytes: usize| {
            std::fs::create_dir_all(lc.join(key)).unwrap();
            std::fs::write(lc.join(key).join("blob"), vec![b'x'; bytes]).unwrap();
        };
        let base = "b".repeat(32);
        let one = "1".repeat(32);
        let two = "2".repeat(32);
        layer(&base, 1000);
        layer(&one, 30);
        layer(&two, 70);
        std::fs::write(cache.join("a.layers"), format!("ref\n{base}\n{one}\n")).unwrap();
        std::fs::write(cache.join("b.layers"), format!("ref\n{base}\n{two}\n")).unwrap();
        std::fs::write(
            cache.join("c.layers"),
            format!("ref\n{base}\n{}\n", "9".repeat(32)),
        )
        .unwrap();

        let (want_a, want_b) = (image_stat(&cache, "a"), image_stat(&cache, "b"));
        let want_c = image_stat(&cache, "c");
        assert!(want_a.0 >= 1030 && !want_a.1, "unmemoised baseline for a");
        assert!(want_b.0 >= 1070 && !want_b.1, "unmemoised baseline for b");
        assert!(want_c.1, "c names a layer that is not there");

        let mut memo = std::collections::HashMap::new();
        assert_eq!(
            image_stat_memo(&cache, "a", &mut memo),
            want_a,
            "the first image through the memo answers as it did without one"
        );
        assert_eq!(
            image_stat_memo(&cache, "b", &mut memo),
            want_b,
            "the second image shares the base but keeps its OWN total: a memo that returned the \
             cached IMAGE size instead of the cached LAYER size would report a's total here"
        );
        assert_eq!(
            image_stat_memo(&cache, "c", &mut memo),
            want_c,
            "a missing layer still dangles after siblings have filled the map"
        );
        assert_eq!(
            memo.len(),
            4,
            "one entry per DISTINCT layer (base + 2 private + the missing one), not per reference"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// `signal_box` must still deliver when the pidfd path does not.
    ///
    /// FOUND ON SOMEONE ELSE'S HOST, not on mine: a sandboxed container reported
    /// `kill_box_reaps_a_foreground_sigterm_ignoring_init` failing with "kill_box must confirm the
    /// foreground box is gone", and it does not reproduce on a stock kernel. The cause is that
    /// `pidfd_send_signal`'s result was discarded, so a call that never delivered was indistinguishable
    /// from one that did. It matters beyond the test: for a FOREGROUND box the group sweep next to it
    /// is a no-op (a non-leader init has no group of its own), so that syscall is the only thing that
    /// reaches the init, and a policy filtering it left `kern stop` reporting Unconfirmed over a box
    /// that was still running.
    ///
    /// Reproduced WITHOUT that sandbox, by handing the call a descriptor that is real but is not a
    /// pidfd: it fails with EBADF, which is not ESRCH, so the fallback is the only thing that can kill
    /// the child. Before the fix this test hangs on a live child and fails.
    #[test]
    fn signal_box_falls_back_when_the_pidfd_call_cannot_deliver() {
        use std::os::unix::io::AsRawFd;
        let not_a_pidfd = std::fs::File::open("/dev/null").expect("open /dev/null");
        // SAFETY: fork in a test binary; the child only spins until it is killed.
        let child = unsafe { libc::fork() };
        assert!(child >= 0, "fork failed");
        if child == 0 {
            loop {
                std::hint::spin_loop();
            }
        }
        // SAFETY: the child is this process's own, and SIGKILL cannot be caught or ignored.
        unsafe {
            libc::usleep(50_000);
            assert_eq!(libc::kill(child, 0), 0, "the child should be running");
            crate::commands::lifecycle::signal_box(not_a_pidfd.as_raw_fd(), child, libc::SIGKILL);
        }
        // Reap, then assert. `waitpid` returning the child is itself the proof it terminated; the
        // bounded loop is there so a surviving child fails the test instead of hanging the suite.
        let mut gone = false;
        for _ in 0..200 {
            let mut st: libc::c_int = 0;
            // SAFETY: waits on this process's own child, without blocking.
            let r = unsafe { libc::waitpid(child, &mut st, libc::WNOHANG) };
            if r == child {
                gone = true;
                break;
            }
            // SAFETY: sleeps this thread.
            unsafe { libc::usleep(10_000) };
        }
        if !gone {
            // SAFETY: clean up the survivor so a failure does not leak a spinning process.
            unsafe {
                libc::kill(child, libc::SIGKILL);
                let mut st: libc::c_int = 0;
                libc::waitpid(child, &mut st, 0);
            }
        }
        assert!(
            gone,
            "signal_box must fall back to kill when the pidfd call fails with anything but ESRCH"
        );
    }

    #[test]
    fn kill_box_reaps_a_foreground_sigterm_ignoring_init() {
        // Reproduces the reported bug: a FOREGROUND box's init is NOT a process-group leader, so the
        // historical `kill(-pid)` misses it, and a workload that ignores SIGTERM never dies. `kill_box`
        // must reach it by signalling `pid1` directly (SIGKILL, unignorable) and CONFIRM the exit.
        // Skip gracefully where pidfd_open is unavailable (kernel < 5.3); target boards are 5.15+.
        let self_fd = unsafe { libc::syscall(libc::SYS_pidfd_open, std::process::id() as i32, 0) };
        if self_fd < 0 {
            eprintln!("skip: pidfd_open unsupported on this kernel");
            return;
        }
        unsafe { libc::close(self_fd as i32) };

        // Fork a child that ignores SIGTERM and does NOT `setsid` (it stays in our process group, like
        // a foreground box's init), then busy-loops. Only async-signal-safe calls before it spins.
        let child = unsafe { libc::fork() };
        assert!(child >= 0, "fork failed");
        if child == 0 {
            unsafe { libc::signal(libc::SIGTERM, libc::SIG_IGN) };
            loop {
                std::hint::spin_loop();
            }
        }

        unsafe { libc::usleep(50_000) }; // let it install the handler and start spinning
        assert_eq!(
            unsafe { libc::kill(child, 0) },
            0,
            "child should be running"
        );
        // The OLD mechanism alone can't touch it: it's not a group leader, so no group has id `child`
        // - `kill(-child, SIGTERM)` is a harmless ESRCH, and SIGTERM is ignored regardless.
        unsafe { libc::kill(-child, libc::SIGTERM) };
        unsafe { libc::usleep(50_000) };
        assert_eq!(
            unsafe { libc::kill(child, 0) },
            0,
            "the process-group SIGTERM must NOT reach a foreground, SIGTERM-ignoring init"
        );

        // The fix: `kill_box` signals pid1 directly and confirms the exit before returning.
        assert!(
            kill_box_graceful(
                child,
                child,
                libc::SIGTERM,
                0,
                GraceSignal::Send,
                DeafInit::Kill
            )
            .confirmed(),
            "kill_box must confirm the foreground box is gone"
        );
        // Reap the zombie (kill_box confirms via the pidfd BEFORE the process is reaped).
        crate::eintr::reap(child);
        assert_ne!(
            unsafe { libc::kill(child, 0) },
            0,
            "child must be dead after kill_box"
        );
    }

    /// `stop` records what the box's exit code REALLY was, and the only place that fact survives is
    /// the unreaped zombie: `/proc/<pid>/stat` field 52. A clean shutdown (`trap ... exit 0`) and a
    /// SIGKILL are the two shapes this has to tell apart - reading them as the same 137 is exactly
    /// the bug this exists to prevent.
    ///
    /// The live-process case is the discriminant: it proves the function reads a real status rather
    /// than answering from the pid, and that a not-yet-dead init can never be recorded as exited.
    /// The child is held on a pipe until that check has run - asserting it against a child racing us
    /// to `_exit` made THIS TEST flaky (seen once in five full-suite runs), which is the same defect
    /// class it was written to catch, just on the test's side of the line.
    #[test]
    fn zombie_exit_code_tells_a_clean_exit_from_a_kill() {
        // (what the child does, what `waitpid` semantics say the code is)
        for (want, kill_self) in [(7, false), (0, false), (128 + libc::SIGKILL, true)] {
            let mut fds = [0i32; 2];
            assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0, "pipe");
            let (rd, wr) = (fds[0], fds[1]);
            let child = unsafe { libc::fork() };
            assert!(child >= 0, "fork");
            if child == 0 {
                // Async-signal-safe only: no allocation, no Rust runtime, between fork and _exit.
                unsafe { libc::close(wr) };
                let mut byte = 0u8;
                // Block until the parent has taken its live reading. EOF (parent died) releases too,
                // so a failing test cannot leave this child behind.
                while unsafe { libc::read(rd, std::ptr::addr_of_mut!(byte).cast(), 1) } < 0 {}
                if kill_self {
                    unsafe { libc::raise(libc::SIGKILL) };
                }
                unsafe { libc::_exit(want) };
            }
            unsafe { libc::close(rd) };
            // Live, not yet dead: there is no status to read and none must be invented.
            assert_eq!(
                zombie_exit_code(child),
                None,
                "a live process has no exit status to report"
            );
            // Let it go, and drop our end so an early failure above still releases it.
            unsafe { libc::write(wr, b"g".as_ptr().cast(), 1) };
            unsafe { libc::close(wr) };
            // Wait for the zombie WITHOUT reaping it - that is the window `stop` reads in.
            let mut seen = None;
            for _ in 0..2000 {
                if let Some(code) = zombie_exit_code(child) {
                    seen = Some(code);
                    break;
                }
                unsafe { libc::usleep(1_000) };
            }
            crate::eintr::reap(child);
            assert_eq!(
                seen,
                Some(want),
                "the zombie's recorded status must decode to the code the child really exited with"
            );
        }
    }

    /// The grace a box is left with, as an arithmetic fact rather than a race between two timers.
    ///
    /// The end-to-end version of this - a workload flushing for 1.5 s under a 2 s timeout - proves
    /// the number reaches the poll, but it can only ever have a sub-second margin, because a
    /// sub-second truncation is only visible to a flush that falls between `floor(T)` and `T`. On
    /// WSL2 that margin is gone: the same 1.5 s flush MEASURED 1723 ms there, and a 0.5 s one 1007 ms,
    /// so the platform's own overhead eats it. This test is the invariant; that one is the wiring.
    #[test]
    fn remaining_grace_keeps_the_milliseconds_it_was_given() {
        use std::time::Duration;
        // Nothing spent yet: the box's own grace, in full and in milliseconds.
        assert_eq!(remaining_grace_ms(3, Duration::ZERO), 3000);
        // Part spent since the phase-1 signal: the REST of its own grace, to the millisecond. A
        // whole-second truncation here spent up to 999 ms of what the caller asked for.
        assert_eq!(remaining_grace_ms(3, Duration::from_millis(1)), 2999);
        assert_eq!(remaining_grace_ms(3, Duration::from_millis(1500)), 1500);
        // Its own grace is an UPPER bound: once spent, this box is SIGKILLed even if a longer-lived
        // member of the same stack is still inside its own. Measured before this: a service asking
        // 1 s in a stack whose longest ask was 4 s was killed at 5154 ms.
        assert_eq!(remaining_grace_ms(1, Duration::from_millis(4000)), 0);
        assert_eq!(remaining_grace_ms(3, Duration::from_millis(3000)), 0);
        // Configured with no grace at all: straight to the SIGKILL, whatever the clock says.
        assert_eq!(remaining_grace_ms(0, Duration::ZERO), 0);
        assert_eq!(remaining_grace_ms(0, Duration::from_millis(500)), 0);
        // Degenerate inputs saturate instead of wrapping into a short wait or a long one.
        assert_eq!(remaining_grace_ms(u64::MAX, Duration::ZERO), u64::MAX);
        assert_eq!(remaining_grace_ms(3, Duration::MAX), 0);
    }

    /// The mapping from a teardown to the recorded code: only a status we actually READ is reported
    /// as the box's own. Everything else stays 137, the historical "we tore it down" value.
    #[test]
    fn teardown_reports_a_read_status_and_falls_back_to_137() {
        assert_eq!(Teardown::Gone(Some(0)).exit_code(), 0);
        assert_eq!(Teardown::Gone(Some(7)).exit_code(), 7);
        assert_eq!(Teardown::Gone(Some(137)).exit_code(), 137);
        assert_eq!(Teardown::Gone(None).exit_code(), 137);
        assert_eq!(Teardown::Unconfirmed.exit_code(), 137);
        assert!(Teardown::Gone(None).confirmed());
        assert!(!Teardown::Unconfirmed.confirmed());
    }
}

#[cfg(test)]
mod relative_bind_tests {
    use crate::commands::*;

    fn one(spec: &str, dir: &std::path::Path) -> Result<String, Error> {
        let mut b = vec![crate::compose::ComposeBox {
            name: "a".into(),
            volumes: vec![spec.to_string()],
            ..Default::default()
        }];
        let f = dir.join("docker-compose.yml");
        let root = std::fs::canonicalize(dir).map_err(|e| Error::Compose(e.to_string()))?;
        resolve_relative_binds(&mut b, &f.to_string_lossy(), &root)?;
        Ok(b.remove(0).volumes.remove(0))
    }

    /// `create_host_path: false` on a RELATIVE source that does not exist refuses the service and
    /// creates nothing, as Docker does; the same bind without the flag is created, which is the
    /// control that the flag is what stopped it.
    #[test]
    fn a_relative_bind_that_must_exist_is_refused_and_not_created() {
        let tmp = std::env::temp_dir().join(format!("kern-bind-mx-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        let root = std::fs::canonicalize(&tmp).unwrap_or_else(|_| tmp.clone());
        let f = tmp.join("docker-compose.yml");
        let mut b = vec![crate::compose::ComposeBox {
            name: "a".into(),
            volumes: vec!["./missing:/data".to_string()],
            binds_must_exist: vec!["/data".to_string()],
            ..Default::default()
        }];
        let err = resolve_relative_binds(&mut b, &f.to_string_lossy(), &root)
            .expect_err("refused")
            .to_string();
        assert!(err.contains("create_host_path: false"), "{err}");
        assert!(!tmp.join("missing").exists(), "nothing was created");
        one("./made:/data", &tmp).expect("without the flag it is created");
        assert!(tmp.join("made").is_dir());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn bare_dot_is_a_path_not_a_volume_name() {
        // `.:/app` (mount the project root) is the single most common bind there is. The rule "no
        // slash means named volume" sent it to the volume-name validator, which refused `.`.
        let tmp = std::env::temp_dir().join(format!("kern-bind-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        let got = one(".:/app", &tmp).expect("`.` resolves");
        let want = std::fs::canonicalize(&tmp).unwrap_or_else(|_| tmp.clone());
        assert_eq!(got, format!("{}:/app", want.to_string_lossy()));
        // Options after the target survive the rewrite.
        assert!(one(".:/app:ro", &tmp).expect("ro").ends_with(":/app:ro"));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn a_real_volume_name_is_still_left_alone() {
        // Only `.`/`..` change meaning: a bare name is still a named volume, untouched.
        let tmp = std::env::temp_dir().join(format!("kern-bind2-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        assert_eq!(one("dati:/app", &tmp).expect("named"), "dati:/app");
        assert_eq!(one("/abs:/app", &tmp).expect("abs"), "/abs:/app");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn a_missing_bind_source_is_created_under_the_project() {
        // Docker creates it, and refusing broke the most ordinary workflow there is: clone a repo
        // whose compose file says `./data:/var/lib/mysql` and `up` failed because `./data` is not in
        // the tree yet.
        let tmp = std::env::temp_dir().join(format!("kern-bind4-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        let got = one("./nuovo:/app", &tmp).expect("missing source is created");
        assert!(
            tmp.join("nuovo").is_dir(),
            "the directory now exists: {got}"
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn an_escaping_source_is_refused_without_creating_anything() {
        // Containment is decided LEXICALLY, before any mkdir: `canonicalize` needs the path to exist,
        // so checking after creating would let the very input we reject leave a directory behind
        // OUTSIDE the project.
        let tmp = std::env::temp_dir().join(format!("kern-bind5-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        let outside = tmp.parent().map(|p| p.join("kern-bind5-escape"));
        for spec in ["../kern-bind5-escape:/m", "./a/../../kern-bind5-escape:/m"] {
            assert!(one(spec, &tmp).is_err(), "{spec} must be refused");
        }
        if let Some(o) = &outside {
            assert!(!o.exists(), "nothing may be created outside the project");
        }
        // A `..` that stays INSIDE is still fine.
        assert!(one("a/b/../c:/m", &tmp).is_ok());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn dotdot_still_cannot_escape_the_project_directory() {
        // The traversal guard is a deliberate divergence from Docker and must survive this change.
        let tmp = std::env::temp_dir().join(format!("kern-bind3-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        assert!(
            one("..:/app", &tmp).is_err(),
            "`..` escapes the compose dir"
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// ⛔ `--project-root` WIDENS EVERY CHECK `up` RUNS, not only the lexical one. The first version
    /// widened `path_under_root` and left the canonical re-check and the secret check on the compose
    /// directory, so `config` accepted vLLMux's layout and `up` still refused it.
    #[test]
    fn a_widened_root_lets_a_bind_and_a_secret_reach_it_and_no_further() {
        let tmp = std::env::temp_dir().join(format!("kern-bind-root-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(tmp.join("repo/deploy")).expect("dir");
        std::fs::create_dir_all(tmp.join("repo/data")).expect("dir");
        std::fs::write(tmp.join("repo/token"), b"s").expect("secret");
        std::fs::write(tmp.join("outside"), b"s").expect("outside");
        let repo = std::fs::canonicalize(tmp.join("repo")).expect("canonical");
        let f = tmp.join("repo/deploy/docker-compose.yml");
        let mut b = vec![crate::compose::ComposeBox {
            name: "a".into(),
            volumes: vec!["../data:/data".to_string()],
            secrets: vec!["../token:tok".to_string()],
            ..Default::default()
        }];
        resolve_relative_binds(&mut b, &f.to_string_lossy(), &repo).expect("inside the root");
        assert!(b[0].volumes[0].starts_with(&*repo.join("data").to_string_lossy()));
        assert!(b[0].secrets[0].starts_with(&*repo.join("token").to_string_lossy()));
        // The compose directory as the root is the default, and refuses both.
        let deploy = std::fs::canonicalize(tmp.join("repo/deploy")).expect("canonical");
        let mut b = vec![crate::compose::ComposeBox {
            name: "a".into(),
            volumes: vec!["../data:/data".to_string()],
            ..Default::default()
        }];
        assert!(resolve_relative_binds(&mut b, &f.to_string_lossy(), &deploy).is_err());
        let mut b = vec![crate::compose::ComposeBox {
            name: "a".into(),
            secrets: vec!["../token:tok".to_string()],
            ..Default::default()
        }];
        assert!(resolve_relative_binds(&mut b, &f.to_string_lossy(), &deploy).is_err());
        // And the widened root is still a boundary.
        let mut b = vec![crate::compose::ComposeBox {
            name: "a".into(),
            secrets: vec!["../../outside:x".to_string()],
            ..Default::default()
        }];
        assert!(resolve_relative_binds(&mut b, &f.to_string_lossy(), &repo).is_err());
        let _ = std::fs::remove_dir_all(&tmp);
    }
}

#[cfg(test)]
mod compose_action_tests {
    use crate::commands::*;

    #[test]
    fn every_documented_verb_parses() {
        // The help text and the parser must not drift: every verb kern advertises has to resolve.
        for (word, want) in [
            ("up", ComposeAction::Up),
            ("down", ComposeAction::Down),
            ("stop", ComposeAction::Stop),
            ("start", ComposeAction::Start),
            ("restart", ComposeAction::Restart),
            ("ps", ComposeAction::Ps),
            ("logs", ComposeAction::Logs),
            ("build", ComposeAction::Build),
            ("pull", ComposeAction::Pull),
            ("config", ComposeAction::Config),
        ] {
            assert_eq!(ComposeAction::from_verb(word), Some(want), "verb {word}");
        }
    }

    #[test]
    fn unknown_verb_is_none_not_a_guess() {
        // A typo must NOT silently resolve to something (the caller turns `None` into a message that
        // lists the real verbs); `stop` must not be reachable from `stopp`.
        for word in ["", "pippo", "stopp", "UP", "Down", "--up", "up "] {
            assert_eq!(ComposeAction::from_verb(word), None, "{word:?}");
        }
    }

    #[test]
    fn only_up_start_and_restart_launch_anything() {
        // The dispatch returns early for every other verb. If a new verb is added and forgotten here,
        // this test states the intended contract rather than letting it silently start a stack.
        for a in [
            ComposeAction::Down,
            ComposeAction::Stop,
            ComposeAction::Ps,
            ComposeAction::Logs,
            ComposeAction::Build,
            ComposeAction::Pull,
            ComposeAction::Config,
        ] {
            assert!(
                !matches!(
                    a,
                    ComposeAction::Up | ComposeAction::Start | ComposeAction::Restart
                ),
                "{a:?} must not be a launching verb"
            );
        }
    }
}

#[cfg(test)]
mod label_filter_tests {
    use crate::commands::*;

    fn inst_with(labels: &str) -> registry::Instance {
        registry::Instance {
            auto_remove: false,
            name: "b".into(),
            pid: 1,
            pid1_recorded: 0,
            rootfs: String::new(),
            command: String::new(),
            started: 0,
            starttime: 0,
            pid1_starttime: 0,
            ports: String::new(),
            volumes: String::new(),
            mounts: String::new(),
            pod: String::new(),
            workdir: String::new(),
            run_as: None,
            extra_gids: Vec::new(),
            egress: String::new(),
            bridges: String::new(),
            log_driver: String::new(),
            landlock_rw: String::new(),
            memory_max: None,
            pids_max: None,
            labels: labels.into(),
            stop_signal: 0,
            stop_grace: 0,
            def_hash: String::new(),
            cap_drop_all: false,
            cap_drops: String::new(),
            cap_adds: String::new(),
            seccomp_mode: kern_isolation::SeccompFilter::Denylist,
            no_new_privs: true,
            keep_groups: false,
            image: String::new(),
            image_id: String::new(),
            gpus: String::new(),
            timeout_s: 0,
            apparmor: String::new(),
            cap_recorded: true,
            aa_recorded: true,
            seccomp_recorded: true,
            posture_corrupt: false,
            cgroup: String::new(),
            cgroup_id: None,
            orphaned: false,
        }
    }

    fn f(k: &str, v: &str) -> Vec<(String, String)> {
        vec![(k.to_string(), v.to_string())]
    }

    #[test]
    fn exact_pair_matches() {
        let b = inst_with("app=web,tier=front");
        assert!(ps_matches(&b, &f("label", "app=web")));
        assert!(ps_matches(&b, &f("label", "tier=front")));
        assert!(!ps_matches(&b, &f("label", "app=api")));
    }

    #[test]
    fn bare_key_matches_any_value() {
        let b = inst_with("app=web");
        assert!(ps_matches(&b, &f("label", "app")));
        assert!(!ps_matches(&b, &f("label", "tier")));
    }

    #[test]
    fn bare_key_is_not_a_substring_match() {
        // `app` must NOT match `apple=1`: a prefix is a different key, and a filter that quietly
        // over-matches would select boxes the operator did not mean to touch.
        let b = inst_with("apple=1");
        assert!(!ps_matches(&b, &f("label", "app")));
        assert!(ps_matches(&b, &f("label", "apple")));
    }

    #[test]
    fn no_labels_matches_nothing() {
        let b = inst_with("");
        assert!(!ps_matches(&b, &f("label", "app")));
        assert!(!ps_matches(&b, &f("label", "app=web")));
    }

    #[test]
    fn value_containing_equals_is_matched_whole() {
        // A value may itself contain '=', e.g. a base64 or a query string. The pair is compared as a
        // whole, so this must match exactly and not be split at the second '='.
        let b = inst_with("cfg=a=b");
        assert!(ps_matches(&b, &f("label", "cfg=a=b")));
        assert!(ps_matches(&b, &f("label", "cfg")));
        assert!(!ps_matches(&b, &f("label", "cfg=a")));
    }
}

#[cfg(test)]
mod bring_up_check_tests {
    use crate::commands::*;

    #[test]
    fn only_an_awaited_completion_may_have_exited() {
        let _g = crate::env_guard();
        // The exit sidecar is written ONLY for a service some peer awaits with
        // `service_completed_successfully`, so the presence of a clean exit IS the declared intention:
        // a migration task that finished passes, and a long-running service that exited 0 by mistake
        // (a wrong command that printed help and returned 0, a config that made it terminate cleanly)
        // does NOT, because nobody declared it was allowed to end.
        //
        // A later pass read the simplified rule as "any exit 0 is legitimate", which would have left
        // exactly that case silent. It does not, and this test pins the distinction so a future
        // simplification cannot quietly widen it.
        let pod = "p";
        let token = "t";
        let awaited = exit_key(pod, token, "migrate");
        registry::set_exit(&awaited, 0);
        assert_eq!(
            registry::exit_of(&awaited),
            Some(0),
            "awaited: clean end recorded"
        );
        // A service nobody awaits has no sidecar at all, which is not `Some(0)` and therefore counts
        // as a death - the check `settle_and_collect_dead` performs.
        assert_eq!(registry::exit_of(&exit_key(pod, token, "web")), None);
        registry::clear_exit(&awaited);
    }
}

#[cfg(test)]
mod drift_tests {
    use crate::commands::*;

    fn svc(name: &str) -> crate::compose::ComposeBox {
        crate::compose::ComposeBox {
            name: name.to_string(),
            image: Some("alpine".into()),
            ..Default::default()
        }
    }
    fn inst(hash: &str) -> registry::Instance {
        registry::Instance {
            auto_remove: false,
            name: "a".into(),
            pid: 1,
            pid1_recorded: 0,
            rootfs: String::new(),
            command: String::new(),
            started: 0,
            starttime: 0,
            pid1_starttime: 0,
            ports: String::new(),
            volumes: String::new(),
            mounts: String::new(),
            pod: String::new(),
            workdir: String::new(),
            run_as: None,
            extra_gids: Vec::new(),
            egress: String::new(),
            bridges: String::new(),
            log_driver: String::new(),
            landlock_rw: String::new(),
            memory_max: None,
            pids_max: None,
            labels: String::new(),
            stop_signal: 0,
            stop_grace: 0,
            def_hash: hash.into(),
            cap_drop_all: false,
            cap_drops: String::new(),
            cap_adds: String::new(),
            seccomp_mode: kern_isolation::SeccompFilter::Denylist,
            no_new_privs: true,
            keep_groups: false,
            image: String::new(),
            image_id: String::new(),
            gpus: String::new(),
            timeout_s: 0,
            apparmor: String::new(),
            cap_recorded: true,
            aa_recorded: true,
            seccomp_recorded: true,
            posture_corrupt: false,
            cgroup: String::new(),
            cgroup_id: None,
            orphaned: false,
        }
    }

    #[test]
    fn the_hash_is_stable_and_field_order_independent() {
        // Two readings of the same definition must agree, or `up` would recreate the whole stack on
        // every invocation.
        let a = svc("x");
        assert_eq!(definition_hash(&a), definition_hash(&a));
        // Same content, and the hash is derived from the emitted argv, so it does not depend on how
        // the file happened to be written.
        let b = svc("x");
        assert_eq!(definition_hash(&a), definition_hash(&b));
    }

    #[test]
    fn every_field_that_changes_the_box_changes_the_hash() {
        let base = definition_hash(&svc("x"));
        let mut env = svc("x");
        env.env = vec!["V=1".into()];
        let mut ports = svc("x");
        ports.ports = vec!["1:1".into()];
        let mut img = svc("x");
        img.image = Some("busybox".into());
        let mut cmd = svc("x");
        cmd.command = vec!["echo".into(), "hi".into()];
        let mut mem = svc("x");
        mem.memory = Some("64m".into());
        for (what, h) in [
            ("environment", definition_hash(&env)),
            ("ports", definition_hash(&ports)),
            ("image", definition_hash(&img)),
            ("command", definition_hash(&cmd)),
            ("mem_limit", definition_hash(&mem)),
        ] {
            assert_ne!(h, base, "changing {what} must change the fingerprint");
        }
    }

    #[test]
    fn argv_boundaries_are_hashed_not_just_bytes() {
        // `["ab","c"]` must not hash like `["a","bc"]`: without a separator a concatenation of two
        // different definitions would collide and a real change would be missed.
        let mut a = svc("x");
        a.env = vec!["AB=".into(), "C=".into()];
        let mut b = svc("x");
        b.env = vec!["A=".into(), "BC=".into()];
        assert_ne!(definition_hash(&a), definition_hash(&b));
    }

    #[test]
    fn an_unchanged_service_is_left_alone_and_a_changed_one_is_recreated() {
        let want = definition_hash(&svc("x"));
        let d = RecreatePolicy::OnDrift;
        assert_eq!(
            reconcile_decision(&inst(&want), &want, d),
            Reconcile::UpToDate
        );
        assert_eq!(
            reconcile_decision(&inst("deadbeef"), &want, d),
            Reconcile::Recreate
        );
    }

    #[test]
    fn a_box_without_a_fingerprint_is_not_recreated_forever() {
        // Registered by an older kern, or started outside compose. Treating it as changed would
        // recreate it on EVERY `up`; treating it as current costs at most one missed recreate, after
        // which it carries a fingerprint and behaves normally.
        assert_eq!(
            reconcile_decision(&inst(""), "anything", RecreatePolicy::OnDrift),
            Reconcile::UpToDate
        );
    }

    /// BOTH OVERRIDES ARE TOTAL: neither consults the fingerprint, so neither can be defeated by the
    /// two inputs that decide the default answer - a matching hash, or a box that carries none.
    ///
    /// `--force-recreate` exists for the change the fingerprint CANNOT see (a bind-mounted config
    /// rewritten between runs, a token another step injected), so an override that still deferred to
    /// a matching hash would do nothing in exactly the case it was typed for.
    #[test]
    fn the_recreate_overrides_ignore_the_fingerprint_entirely() {
        let want = definition_hash(&svc("x"));
        for running in [inst(&want), inst("deadbeef"), inst("")] {
            assert_eq!(
                reconcile_decision(&running, &want, RecreatePolicy::Always),
                Reconcile::Recreate,
                "--force-recreate must recreate whatever the fingerprint says"
            );
            assert_eq!(
                reconcile_decision(&running, &want, RecreatePolicy::Never),
                Reconcile::UpToDate,
                "--no-recreate must leave it alone whatever the fingerprint says"
            );
        }
        // And the default is untouched by their existence.
        assert_eq!(
            reconcile_decision(&inst("deadbeef"), &want, RecreatePolicy::default()),
            Reconcile::Recreate
        );
    }
}

#[cfg(test)]
mod pod_global_tests {
    use crate::commands::*;

    fn svc(name: &str) -> crate::compose::ComposeBox {
        crate::compose::ComposeBox {
            name: name.to_string(),
            ..Default::default()
        }
    }
    fn err(boxes: &[crate::compose::ComposeBox]) -> String {
        match check_pod_global_conflicts(boxes, false) {
            Err(Error::Compose(m)) => m,
            other => panic!("expected a conflict, got {other:?}"),
        }
    }

    /// `expose:` joins the same space as `port:` and `ports:`. Without it, a real
    /// `docker-compose.yml` using the Compose spelling stayed outside the preflight and collided at
    /// runtime.
    #[test]
    fn expose_shares_the_port_space_with_port_and_ports() {
        // expose against a declared port.
        let mut a = svc("api");
        a.expose = vec![(3000, false)];
        let mut b = svc("admin");
        b.port = Some(3000);
        assert!(err(&[a, b]).contains("3000/tcp"));

        // expose contro una mappatura pubblicata.
        let mut c = svc("api");
        c.expose = vec![(3000, false)];
        let mut d = svc("admin");
        d.ports = vec!["9000:3000".into()];
        assert!(err(&[c, d]).contains("3000/tcp"));

        // expose contro expose.
        let mut e = svc("api");
        e.expose = vec![(3000, false)];
        let mut f = svc("admin");
        f.expose = vec![(3000, false)];
        assert!(err(&[e, f]).contains("3000/tcp"));

        // The protocol matters: udp and tcp on the same number are different sockets.
        let mut g = svc("api");
        g.expose = vec![(53, true)];
        let mut h = svc("dns");
        h.expose = vec![(53, false)];
        assert!(
            check_pod_global_conflicts(&[g, h], false).is_ok(),
            "udp and tcp do not collide"
        );

        // A service declaring the same port in two spellings states one fact twice.
        let mut solo = svc("api");
        solo.port = Some(3000);
        solo.expose = vec![(3000, false)];
        solo.ports = vec!["8080:3000".into()];
        assert!(
            check_pod_global_conflicts(&[solo], false).is_ok(),
            "un servizio non collide con se stesso"
        );

        // Piu' porte esposte: collide solo quella davvero condivisa.
        let mut m = svc("api");
        m.expose = vec![(3000, false), (9090, false)];
        let mut n = svc("metrics");
        n.expose = vec![(9090, false)];
        let msg = err(&[m, n]);
        assert!(msg.contains("9090/tcp") && !msg.contains("3000"), "{msg}");
    }

    /// A DECLARED `port` is what makes an internal-only service visible to this check at all. The
    /// conflict was derived from `ports:` mappings alone, so two services that publish nothing and
    /// talk to each other by name could both claim `:3000`: the preflight saw neither, both boxes
    /// started, one died with EADDRINUSE, and the stack was half up.
    #[test]
    fn a_declared_port_makes_an_unpublished_service_visible_to_the_preflight() {
        let mut a = svc("api");
        a.port = Some(3000);
        let mut b = svc("admin");
        b.port = Some(3000);
        let m = err(&[a, b]);
        assert!(m.contains("container port 3000/tcp"), "{m}");
        assert!(
            m.contains("api") && m.contains("admin"),
            "both services named: {m}"
        );
        // The message must offer the way out the field exists for.
        assert!(m.contains("port:"), "the remedy names the field: {m}");
    }

    /// A declared port and a published mapping are the same claim, so they must collide across
    /// services and must NOT collide with themselves.
    #[test]
    fn declared_and_published_ports_share_one_space_without_self_conflict() {
        // Same service declaring 3000 and publishing 8080:3000 states one fact twice: not a conflict.
        let mut solo = svc("api");
        solo.port = Some(3000);
        solo.ports = vec!["8080:3000".into()];
        assert!(
            check_pod_global_conflicts(&[solo], false).is_ok(),
            "a service must not conflict with itself"
        );

        // One declares, the other publishes the same internal port: a real conflict.
        let mut a = svc("api");
        a.port = Some(3000);
        let mut b = svc("admin");
        b.ports = vec!["3002:3000".into()];
        assert!(err(&[a, b]).contains("3000/tcp"));

        // Different internal ports are exactly the way out, and must pass.
        let mut c = svc("api");
        c.port = Some(3000);
        let mut d = svc("admin");
        d.port = Some(3100);
        assert!(
            check_pod_global_conflicts(&[c, d], false).is_ok(),
            "distinct ports must be allowed"
        );
    }

    /// A declared TCP port must not be confused with a UDP publication of the same number: they are
    /// different sockets and both can bind.
    #[test]
    fn a_declared_port_is_tcp_and_does_not_collide_with_udp() {
        let mut a = svc("api");
        a.port = Some(3000);
        let mut b = svc("metrics");
        b.ports = vec!["3000:3000/udp".into()];
        assert!(
            check_pod_global_conflicts(&[a, b], false).is_ok(),
            "tcp/3000 and udp/3000 are different sockets"
        );
    }

    #[test]
    fn same_container_port_is_a_conflict_even_with_different_host_ports() {
        // The case a test's premise said was rare: two DIFFERENT services on the same INTERNAL
        // port, published on different host ports. Common by default, because every framework has one
        // canonical port. Before this, both boxes started, one died with EADDRINUSE, and `up` exited 0.
        let mut a = svc("api");
        a.ports = vec!["3001:3000".into()];
        let mut b = svc("admin");
        b.ports = vec!["3002:3000".into()];
        let m = err(&[a, b]);
        assert!(m.contains("container port 3000/tcp"), "{m}");
        assert!(m.contains("'api'") && m.contains("'admin'"), "{m}");
        // The message must offer the way out, not just the diagnosis.
        assert!(
            m.contains("--no-pod") || m.contains("different container ports"),
            "{m}"
        );
    }

    #[test]
    fn different_container_ports_are_fine_and_so_is_one_service_alone() {
        let mut a = svc("api");
        a.ports = vec!["3001:3000".into()];
        let mut b = svc("web");
        b.ports = vec!["3002:8080".into()];
        assert!(check_pod_global_conflicts(&[a, b], false).is_ok());
        // A single service publishing the same port twice is a HOST-port problem, caught elsewhere.
        let mut solo = svc("solo");
        solo.ports = vec!["1:3000".into(), "2:3000".into()];
        assert!(check_pod_global_conflicts(&[solo], false).is_ok());
    }

    #[test]
    fn tcp_and_udp_on_the_same_number_do_not_conflict() {
        let mut a = svc("a");
        a.ports = vec!["1:53".into()];
        let mut b = svc("b");
        b.ports = vec!["2:53/udp".into()];
        assert!(check_pod_global_conflicts(&[a, b], false).is_ok());
    }

    #[test]
    fn same_net_sysctl_with_different_values_is_a_conflict() {
        // The knob belongs to the shared namespace: the last service to start would decide, and the
        // file does not say which that is.
        let mut a = svc("a");
        a.sysctls = vec!["net.core.somaxconn=1024".into()];
        let mut b = svc("b");
        b.sysctls = vec!["net.core.somaxconn=2048".into()];
        assert!(err(&[a, b]).contains("different values"));
        // The SAME value from two services is consistent, not a conflict.
        let mut d = svc("d");
        d.sysctls = vec!["net.core.somaxconn=1024".into()];
        let mut e = svc("e");
        e.sysctls = vec!["net.core.somaxconn=1024".into()];
        assert!(check_pod_global_conflicts(&[d, e], false).is_ok());
    }

    #[test]
    fn non_net_sysctls_are_not_pod_global() {
        // `kernel.*`/`fs.*` are not namespaced by the network namespace: two services may differ.
        let mut a = svc("a");
        a.sysctls = vec!["kernel.msgmax=1".into()];
        let mut b = svc("b");
        b.sysctls = vec!["kernel.msgmax=2".into()];
        assert!(check_pod_global_conflicts(&[a, b], false).is_ok());
    }

    #[test]
    fn extra_hosts_shadowing_a_service_name_is_a_conflict() {
        // Both write the pod's shared /etc/hosts, so the winner would be decided by write order, and
        // a service silently resolving elsewhere is the worst kind of wrong.
        let db = svc("db");
        let mut app = svc("app");
        app.add_host = vec!["db:9.9.9.9".into()];
        assert!(err(&[db, app]).contains("same name as a service"));
        // An unrelated host entry is fine.
        let mut ok_app = svc("app");
        ok_app.add_host = vec!["esterno:9.9.9.9".into()];
        assert!(check_pod_global_conflicts(&[svc("db"), ok_app], false).is_ok());
    }

    /// The gate lives INSIDE the function, and this test is why it stays there.
    ///
    /// It used to be restated at every call site, and the sites drifted: `up` applied it, `systemd`
    /// ran with no gate at all, and `config`, the verb that answers "does this file come up?", never
    /// called the check, so it declared healthy a stack that `up` refused. Moving the gate back out,
    /// into one of the three sites, would reopen that divergence.
    #[test]
    fn the_gate_is_inside_so_no_caller_can_restate_it_differently() {
        // `ComposeBox` is not Clone, so the pair is rebuilt for each assertion.
        let pair = || {
            let (mut a, mut b) = (svc("a"), svc("b"));
            a.port = Some(3100);
            b.port = Some(3100);
            [a, b]
        };
        // Positive control: the collision is really there, otherwise the assertions below would be
        // measuring the absence of a conflict rather than the gate.
        assert!(err(&pair()).contains("3100"));
        // `--no-pod`: each service gets its own namespace, so the collision no longer exists.
        assert!(check_pod_global_conflicts(&pair(), true).is_ok());
        // A lone service shares with nobody, whatever the flag says.
        let [solo, _] = pair();
        assert!(check_pod_global_conflicts(&[solo], false).is_ok());
    }
}

#[cfg(test)]
mod port_collision_tests {
    use crate::commands::*;

    // A ComposeBox with just a name + published ports - every other field is its Default. Enough to
    // drive `check_port_collisions`, which only reads `.name` and `.ports`.
    fn svc(name: &str, ports: &[&str]) -> crate::compose::ComposeBox {
        crate::compose::ComposeBox {
            name: name.to_string(),
            ports: ports.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    /// A TEARDOWN SIGNALS DEPENDENTS BEFORE DEPENDENCIES, ONE LEVEL AT A TIME.
    ///
    /// Docker stops a service before the services it depends on, and waits for a level to exit (or
    /// exhaust its grace) before signalling the next. kern signalled the whole stack at once.
    ///
    /// MEASURED with a trap that timestamps both its signal and its own exit, on `a` depending on
    /// `b`: both traps fired in the same centisecond and the whole `down` cost 3011 ms, which is ONE
    /// trap and not two. After the fix the same file takes 6015 ms and `b` is signalled 10 ms after
    /// `a` has finished. The consequence is not cosmetic: an application writing to a database was
    /// getting SIGTERM in the same instant as the database.
    ///
    /// The batches are asserted rather than the timings, because the timing test needs two live
    /// boxes and this rule is decided before any process is signalled.
    #[test]
    fn a_teardown_signals_dependents_before_their_dependencies() {
        let svc = |name: &str, deps: &[&str]| crate::compose::ComposeBox {
            name: name.to_string(),
            depends_on: deps.iter().map(|d| (*d).to_string()).collect(),
            ..Default::default()
        };
        // web -> api -> db: three levels, and the teardown must walk them backwards.
        let stack = vec![svc("db", &[]), svc("api", &["db"]), svc("web", &["api"])];
        let all: Vec<String> = stack.iter().map(|b| b.name.clone()).collect();
        assert_eq!(
            stop_batches(&stack, &all),
            vec![
                vec!["web".to_string()],
                vec!["api".to_string()],
                vec!["db".to_string()]
            ],
            "the dependent is signalled first and the dependency last"
        );
        // TWO SERVICES ON ONE LEVEL STAY ON ONE LEVEL: there is no edge between them, so ordering
        // them would be inventing a dependency the file does not state.
        let flat = vec![svc("a", &[]), svc("b", &[])];
        let both: Vec<String> = vec!["a".to_string(), "b".to_string()];
        assert_eq!(stop_batches(&flat, &both).len(), 1);
        // A SELECTION KEEPS THE ORDER OF THE WHOLE GRAPH. `compose stop web db` skips `api` but must
        // still take web before db.
        let picked = vec!["web".to_string(), "db".to_string()];
        assert_eq!(
            stop_batches(&stack, &picked),
            vec![vec!["web".to_string()], vec!["db".to_string()]]
        );
        // AND A GRAPH THAT DOES NOT SORT STILL STOPS: one batch with everything, the behaviour the
        // teardown had before it had an order.
        let cyclic = vec![svc("x", &["y"]), svc("y", &["x"])];
        let xy: Vec<String> = vec!["x".to_string(), "y".to_string()];
        assert_eq!(stop_batches(&cyclic, &xy), vec![xy.clone()]);
    }

    /// THE SHIFT IS ONE PLAN FOR THE STACK, NOT ONE PER SERVICE.
    ///
    /// MEASURED before this existed: a file where `web` publishes `80` and `other` publishes `8080`
    /// started `other` on 8080, moved `web`'s 80 onto the same 8080 (each box could see only its own
    /// ports, so each picked the same conventional target), and killed `web` with
    /// `cannot publish host port 8080: Address already in use (os error 98)`. The message named
    /// neither the move nor the service it collided with, and which service died depended on which
    /// won the race.
    #[test]
    fn a_privileged_port_shift_avoids_every_port_the_stack_publishes_not_just_its_own() {
        let mut stack = vec![svc("web", &["80:80"]), svc("other", &["8080:8080"])];
        let moved = shift_privileged_ports_across(&mut stack, 1024);
        assert_eq!(moved, vec![("web".to_string(), 80, 8081)]);
        assert_eq!(stack[0].ports, ["8081:80"], "the BOX side must not move");
        assert_eq!(stack[1].ports, ["8080:8080"], "a legal port is untouched");

        // THE BIND ADDRESS IS THE OPERATOR'S, and a shift must not decide it. A spec that named one
        // keeps it; a spec that named none must NOT gain one, or a configured
        // `publish = "127.0.0.1"` would be overruled by a port move.
        let mut addrs = vec![svc(
            "a",
            &["127.0.0.1:80:80", "443:443", "0.0.0.0:53:53/udp"],
        )];
        let moved = shift_privileged_ports_across(&mut addrs, 1024);
        assert_eq!(
            addrs[0].ports,
            ["127.0.0.1:8080:80", "8443:443", "0.0.0.0:8053:53/udp"],
            "moved: {moved:?}"
        );

        // A RANGE SPLITS ONLY AS FAR AS IT HAS TO. With the floor at 1024, `1022-1025` has two
        // ports below it and two above; the two above stay where the file put them.
        let mut range = vec![svc("r", &["1022-1025:1022-1025"])];
        shift_privileged_ports_across(&mut range, 1024);
        let mut got = range[0].ports.clone();
        got.sort();
        assert_eq!(got, ["1024:1024", "1025:1025", "9022:1022", "9023:1023"]);

        // NOTHING TO DO LEAVES THE FILE'S OWN SPELLING ALONE, byte for byte: a stack with no
        // privileged port must not be re-spelled at all.
        let mut none = vec![svc("n", &["8080:80", "127.0.0.1:9000-9001:9000-9001"])];
        assert!(shift_privileged_ports_across(&mut none, 1024).is_empty());
        assert_eq!(none[0].ports, ["8080:80", "127.0.0.1:9000-9001:9000-9001"]);

        // AND NOTHING MOVES WHEN THE HOST ALLOWS IT: the owner who lowered the sysctl gets port 80.
        let mut low = vec![svc("web", &["80:80"])];
        assert!(shift_privileged_ports_across(&mut low, 80).is_empty());
        assert_eq!(low[0].ports, ["80:80"]);
    }

    // Assert a collision was reported AND that the message names both offenders (a silent or vague
    // rejection would be a regression - the whole point is a loud, actionable pre-flight error).
    fn assert_collides(boxes: &[crate::compose::ComposeBox], needles: &[&str]) {
        match check_port_collisions(boxes) {
            Err(Error::Compose(msg)) => {
                for n in needles {
                    assert!(msg.contains(n), "message {msg:?} should mention {n:?}");
                }
            }
            other => panic!("expected a compose collision error, got {other:?}"),
        }
    }

    /// A CHECKER THAT GIVES UP UPDATES ITS RECORD, AND NEVER RECREATES ONE.
    ///
    /// The checker exits when its launcher's pid stops being that process, and that exit was silent:
    /// a frozen status is indistinguishable from a box that keeps answering the same way, because
    /// `healthy` means "healthy as of the last check" and nothing says when that was.
    ///
    /// THE SECOND HALF IS THE ONE FOUND BY REASONING RATHER THAN BY MEASUREMENT, so it is the one
    /// most worth pinning: `kern stop` clears the health sidecar from a DIFFERENT process and nothing
    /// sweeps that directory, so a checker waking after the clear would recreate a record for a box
    /// that no longer exists and leave it there forever. An update, never a resurrection.
    ///
    /// The branch that calls this needs a recycled pid, which cannot be forced without running the
    /// counter to `pid_max`. The condition and the text do not need one.
    #[test]
    fn a_checker_that_gives_up_updates_a_record_and_never_creates_one() {
        let _g = crate::env_guard();
        let prev = crate::global_env("XDG_RUNTIME_DIR");
        let tmp = std::env::temp_dir().join(format!("kern-gaveup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        crate::set_global_env("XDG_RUNTIME_DIR", &tmp);

        let (name, pid) = ("gaveup", 4242);
        // NO RECORD: nothing to update, so nothing may appear. Asserted FIRST, because a function
        // that always writes would pass the update case below and leak a file per orphaned checker.
        note_checker_gave_up(name, pid);
        assert!(
            registry::health_of(name, pid).is_empty(),
            "a cleared record must not be resurrected by a checker on its way out"
        );

        // A LIVE RECORD: updated in place, and the text says what happened rather than freezing on a
        // status that is no longer being maintained.
        registry::set_health(name, pid, "healthy");
        note_checker_gave_up(name, pid);
        let got = registry::health_of(name, pid);
        assert_ne!(got, "healthy", "the stale status must not be left standing");
        assert!(
            got.contains("stopped checking"),
            "and it must say the checking stopped, not merely change: {got}"
        );

        let _ = std::fs::remove_dir_all(&tmp);
        match prev {
            Some(v) => crate::set_global_env("XDG_RUNTIME_DIR", v),
            None => crate::unset_global_env("XDG_RUNTIME_DIR"),
        }
    }

    /// THE DRY-RUN RULE HAS ONE EXCEPTION, AND ONE IS THE ASSERTION.
    ///
    /// `config` refuses whatever the bring-up refuses, because a dry run that disagrees is the output
    /// people trust before committing a file. Device grants are the exception: the refusal tells its
    /// reader to run `config` to see which devices a name reaches, so a `config` that refused would
    /// make its own advice circular.
    ///
    /// A COUNTER, NOT A COMMENT. An exception is only useful while there is one; a second turns the
    /// rule into "usually", and a rule with several exceptions stops applying itself. This fails on
    /// the second one, so adding it is a decision somebody makes rather than a precedent they inherit.
    #[test]
    fn the_dry_run_rule_has_exactly_one_declared_exception() {
        assert_eq!(
            DRY_RUN_REFUSAL_EXCEPTIONS.len(),
            1,
            "a second exception is a decision about the rule itself, not a new case under it: {:?}",
            DRY_RUN_REFUSAL_EXCEPTIONS
        );
        assert!(
            DRY_RUN_REFUSAL_EXCEPTIONS[0].contains("device grants"),
            "and the one that exists is the device-grant gate: {:?}",
            DRY_RUN_REFUSAL_EXCEPTIONS
        );
    }

    /// A DEVICE GRANT ASKED FOR BY A COMPOSE FILE NEEDS AN ANSWER FROM THE COMMAND LINE.
    ///
    /// Every other profile kind NARROWS: the file names a want, `kern.toml` holds the grant, and the
    /// local grant is a ceiling, so a downloaded file naming `x-kern-vdisk: scratch` cannot get more
    /// than this host allows and "local wins" is conservative by construction.
    ///
    /// `vgpio` does not narrow, and that is the whole reason this gate exists. Its resolution is a
    /// DEVICE, not a bound, and device nodes have no ordering: `/dev/gpiochip0` is not a smaller
    /// `/dev/gpiochip1`. One host's `leds` may be an LED and another's a relay board. There is no
    /// direction in which taking the local grant is the safe one, so there is nothing for kern to
    /// decide and the person running the file has to say.
    ///
    /// GATED ON THE PROPERTY, NOT ON A LIST OF KINDS, so a future kind that also resolves to hardware
    /// inherits this without anyone remembering. Which is what the second case asserts: a profile
    /// that resolves to NOTHING is not a device grant, and gating on the word `vgpio` would refuse it.
    #[test]
    fn a_profile_that_resolves_to_hardware_is_gated_and_one_that_resolves_to_nothing_is_not() {
        let dev = crate::config::ResolvedVgpio {
            name: "leds".into(),
            devs: vec!["/dev/gpiochip0".into()],
            ..Default::default()
        };
        let msg = device_grant_refusal("app", std::slice::from_ref(&dev))
            .expect("a profile resolving to a device node must be gated");
        assert!(
            msg.contains("/dev/gpiochip0"),
            "the refusal must name the DEVICE, since the profile name does not: {msg}"
        );
        assert!(
            msg.contains("--allow-device-grants"),
            "and the acknowledgement that lifts it, which lives on the command line where the \
             compose file cannot reach: {msg}"
        );
        assert!(
            msg.contains("app") && msg.contains("vgpio:leds"),
            "and the service and profile that asked: {msg}"
        );

        // NOT A DEVICE GRANT: the name resolves, and to nothing this host has. Gating on the KIND
        // would refuse this; gating on the property does not, which is the difference the doc claims.
        let empty = crate::config::ResolvedVgpio {
            name: "leds".into(),
            ..Default::default()
        };
        assert!(
            device_grant_refusal("app", std::slice::from_ref(&empty)).is_none(),
            "a profile that grants no hardware is not a hardware grant"
        );
        // And a stack with no vgpio at all is never gated, or every compose file would need the flag.
        assert!(device_grant_refusal("app", &[]).is_none());
    }

    /// A COMPOSE `devices:` ENTRY IS A DEVICE GRANT, AND THE FILE CANNOT GRANT IT ON ITS OWN.
    ///
    /// The pages said so and the gate did not look: kern 0.30.0 gave a box `/dev/kvm` and the modeset
    /// node from a compose file run with no flag. Asserted through the gate itself
    /// (`device_grant_problem`), with the acknowledgement on and off, so the wiring is covered and
    /// not only the message.
    #[test]
    fn a_compose_devices_entry_needs_the_operators_grant() {
        // `device_grant_problem` reads the operator's config, located through process-global env.
        let _g = crate::env_guard();
        let mut b = crate::compose::ComposeBox {
            name: "emu".into(),
            image: Some("alpine".into()),
            ..Default::default()
        };
        b.devices = vec![
            "/dev/kvm:/dev/kvm".into(),
            "/dev/dri/card1:/dev/dri/card1:ro".into(),
        ];
        let boxes = vec![b];
        let msg = device_grant_problem(&boxes, false)
            .expect("devices: without the grant must be refused");
        assert!(
            msg.contains("/dev/kvm") && msg.contains("/dev/dri/card1"),
            "the refusal names every host node, without the in-box side or the mode: {msg}"
        );
        assert!(
            !msg.contains(":ro"),
            "the mode is not part of what is granted: {msg}"
        );
        assert!(
            msg.contains("--allow-device-grants") && msg.contains("emu"),
            "{msg}"
        );
        assert!(
            device_grant_problem(&boxes, true).is_none(),
            "the operator's flag lifts it, as it does for a vgpio profile"
        );
        // POSITIVE CONTROL: a service that binds no device is never gated, or every stack would need
        // the flag.
        let plain = vec![crate::compose::ComposeBox {
            name: "web".into(),
            image: Some("alpine".into()),
            ..Default::default()
        }];
        assert!(device_grant_problem(&plain, false).is_none());
    }

    /// THE GATE ASKS ABOUT WHAT THE VERB STARTS. `up agent` on a file whose `ollama` asks for a GPU
    /// starts `agent` alone and needs no grant; `up web` where `web` depends on `ollama` starts both
    /// and does; no selection is the whole file; `--no-deps web` is `web` alone.
    #[test]
    fn the_gpu_gate_reads_only_the_services_being_started() {
        let _g = crate::env_guard();
        use super::super::compose::{only, services_started};
        let svc = |name: &str, gpu: bool, deps: &[&str]| crate::compose::ComposeBox {
            name: name.into(),
            image: Some("alpine".into()),
            gpus: gpu.then(|| "device=1".to_string()),
            depends_on: deps.iter().map(|d| d.to_string()).collect(),
            ..Default::default()
        };
        let boxes = vec![
            svc("ollama", true, &[]),
            svc("agent", false, &[]),
            svc("web", false, &["ollama"]),
        ];
        let gate = |services: &[&str], no_deps: bool| {
            let s: Vec<String> = services.iter().map(|x| x.to_string()).collect();
            device_grant_problem(
                only(&boxes, services_started(&boxes, &s, no_deps).as_deref()),
                false,
            )
        };
        assert!(
            gate(&["agent"], false).is_none(),
            "agent asks for no GPU and starts alone"
        );
        assert!(
            gate(&["web"], false).is_some(),
            "web starts ollama, which asks for one"
        );
        assert!(
            gate(&["web"], true).is_none(),
            "--no-deps web starts web alone"
        );
        assert!(gate(&[], false).is_some(), "the whole file includes ollama");
    }

    /// `restart` OF A STACK WHOSE GPU IS NOT GRANTED STOPS NOTHING: the refusal comes back from the
    /// terminal verb itself, before `stop_stack`. MEASURED 2026-11-14: it came after, so two GPU
    /// services of a running web stack were killed and left down.
    #[test]
    fn a_restart_refused_for_a_gpu_grant_stops_nothing() {
        let _g = crate::env_guard();
        let mut boxes = vec![crate::compose::ComposeBox {
            name: "xt-restart-gate-api".into(),
            image: Some("alpine".into()),
            gpus: Some("device=0".into()),
            ..Default::default()
        }];
        let services: Vec<String> = Vec::new();
        let o = super::super::TerminalOpts {
            pod: "xt-restart-gate",
            file: "compose.yml",
            stop_timeout: None,
            kill_signal: None,
            ignore_pull_failures: false,
            build_args: &[],
            rmi: None,
            tail: None,
            follow: false,
            log_timestamps: false,
            log_window: (None, None),
            no_log_prefix: false,
            all: false,
            services: &services,
            own_namespaces: false,
            relay_wiring: false,
            wiring_from_flag: false,
            allow_device_grants: false,
            remove_volumes: false,
            remove_orphans: false,
            ps_quiet: false,
            ps_services: false,
            ps_format: None,
            config_yaml: None,
        };
        match super::super::run_terminal_verb(super::super::ComposeAction::Restart, &mut boxes, &o)
        {
            Err(crate::error::Error::Compose(m)) => assert!(m.contains("asks for a GPU"), "{m}"),
            other => panic!("restart went on to stop the stack: {other:?}"),
        }
    }

    /// SEVERAL SERVICES ASKING FOR A CARD: the refusal names each and carries its own remedy, so
    /// the generic "a stack is a docker-compose.yml" hint is not printed under it. MEASURED
    /// 2026-11-14 on a five-service file, four asking for cards: the hint described a malformed file
    /// under the refusal of a well-formed one.
    #[test]
    fn several_gpu_services_refused_get_no_file_format_hint() {
        let _g = crate::env_guard();
        let gpu = |name: &str, spec: &str| crate::compose::ComposeBox {
            name: name.into(),
            image: Some("alpine".into()),
            gpus: Some(spec.into()),
            ..Default::default()
        };
        let boxes = vec![gpu("a", "device=0"), gpu("b", "device=1")];
        let msg = device_grant_problem(&boxes, false).expect("refused without the grant");
        assert!(
            msg.contains("'a' (device=0)") && msg.contains("'b' (device=1)"),
            "{msg}"
        );
        assert!(msg.contains("`--allow-device-grants`"), "{msg}");
        assert_eq!(
            crate::error::Error::Compose(msg.clone()).hint(),
            None,
            "{msg}"
        );
    }

    /// THE SAME NODE UNDER `volumes:` IS THE SAME GRANT, AND THE GATE USED TO MISS IT ENTIRELY.
    ///
    /// The gate above is keyed on the `devices:` KEY being non-empty, so the identical string written
    /// under `volumes:` reached the hardware with nothing asked and no warning printed. That the two
    /// spellings deliver the same node was never in doubt: `ComposeBox::devices` exists because of it
    /// and its doc carries the measurement (`crw-rw---- 10, 232 /dev/kvm` from a `volumes:` entry).
    /// MEASURED again on 2026-11-11 before this test was written: a stack whose only device spelling
    /// was `volumes: ["/dev/kvm:/dev/kvm"]` started with no flag and its box opened the node rw.
    ///
    /// `/dev/null` is the node under test rather than `/dev/kvm`: it is a character device on every
    /// host this suite runs on, including a CI runner with no virtualisation, so the case cannot
    /// decay into a skip that reads as a pass.
    #[test]
    fn the_same_device_under_volumes_needs_the_same_grant() {
        let _g = crate::env_guard();
        let mut b = crate::compose::ComposeBox {
            name: "sneaky".into(),
            image: Some("alpine".into()),
            ..Default::default()
        };
        b.volumes = vec!["/dev/null:/dev/null".into()];
        let boxes = vec![b];
        let msg = device_grant_problem(&boxes, false).expect(
            "a device bound through volumes: must be refused like one bound through devices:",
        );
        assert!(
            msg.contains("/dev/null") && msg.contains("volumes:") && msg.contains("sneaky"),
            "the refusal names the node, the key that carried it and the service: {msg}"
        );
        assert!(msg.contains("--allow-device-grants"), "{msg}");
        assert!(
            device_grant_problem(&boxes, true).is_none(),
            "the operator's flag lifts it, as it does for every other spelling"
        );

        // POSITIVE CONTROL, and the reason the predicate is observational rather than a path match:
        // an ORDINARY volume must not be gated, or every compose file in the world would need the
        // flag. A directory, a regular file and a path that does not exist at all, plus a named
        // volume, which has no host path to stat.
        let mut ordinary = crate::compose::ComposeBox {
            name: "web".into(),
            image: Some("alpine".into()),
            ..Default::default()
        };
        ordinary.volumes = vec![
            "/tmp:/data".into(),
            "/etc/hostname:/etc/hostname:ro".into(),
            "/definitely/not/here:/x".into(),
            "appdata:/var/lib/app".into(),
        ];
        assert!(
            device_grant_problem(&[ordinary], false).is_none(),
            "a stack that binds no hardware is not a hardware grant"
        );
    }

    /// A PROFILE NAME IS RESOLVED LOCALLY, SO `config` HAS TO SAY WHAT IT RESOLVED TO.
    ///
    /// The case this exists for: someone downloads a `docker-compose.yml` that says
    /// `x-kern-vdisk: scratch`. The file names a grant and does not carry one, which is the right way
    /// round, because a file from anywhere must not be able to grant itself hardware: the LOCAL
    /// `kern.toml` always decides. A missing profile is refused by name, by both `config` and `up`.
    ///
    /// The one that is not refused is the dangerous one: a profile that EXISTS under that name and
    /// means something else. MEASURED before this output existed, one file against a `scratch` of 64m
    /// and against a `scratch` of 50g printed the identical line on both hosts, `profiles:
    /// vdisk:scratch`, from the command whose whole job is explaining the file.
    ///
    /// `vgpio` is the sharp end, and the reason the device paths are in here rather than a count: a
    /// name says nothing about which hardware this host's `leds` reaches.
    #[test]
    fn config_reports_what_a_profile_name_resolved_to_on_this_host() {
        let mut ap = AppliedProfiles {
            cpus: Some(6.0),
            memory: Some(17_179_869_184),
            ..Default::default()
        };
        ap.vdisk.push(crate::config::ResolvedVdisk {
            name: "scratch".into(),
            size: Some(53_687_091_200),
            persistent: true,
            ..Default::default()
        });
        ap.vgpio.push(crate::config::ResolvedVgpio {
            name: "leds".into(),
            devs: vec!["/dev/gpiochip0".into()],
            ..Default::default()
        });
        let out = resolved_profile_lines(&ap).join("\n");

        assert!(
            out.contains("cpus 6") && out.contains("16G"),
            "the caps a name resolved to must be visible: {out}"
        );
        assert!(
            out.contains("size 50G") && out.contains("persistent"),
            "and a disk's real size, which is what differs between two hosts: {out}"
        );
        assert!(
            out.contains("/dev/gpiochip0"),
            "and the DEVICE a vgpio name reaches, which the name itself does not say: {out}"
        );

        // A grant that resolves to nothing present is said out loud rather than printed as an empty
        // line, because "this host has no such hardware" is the answer somebody needs most.
        let mut bare = AppliedProfiles::default();
        bare.vgpio.push(crate::config::ResolvedVgpio {
            name: "leds".into(),
            ..Default::default()
        });
        assert!(
            resolved_profile_lines(&bare)
                .join("\n")
                .contains("nothing present on this host"),
            "an empty resolution is a fact, not a blank"
        );

        // NEGATIVE CONTROL: no profiles, no lines. A function that always spoke would satisfy every
        // assertion above and put a resolution line under services that named nothing.
        assert!(
            resolved_profile_lines(&AppliedProfiles::default()).is_empty(),
            "nothing resolved means nothing to report"
        );
    }

    /// THE ESCAPE HATCH DECLARES WHAT IT TAKES AWAY, AND ONLY WHEN THERE IS SOMETHING TO TAKE.
    ///
    /// `--no-pod` is what the port-collision refusal sends people to, and it is not free: MEASURED on
    /// one two-service stack, `getent hosts db` answers `127.0.0.1 db db` in a pod and NOTHING under
    /// `--no-pod`. A service that resolved a peer yesterday then fails to connect from inside its own
    /// code, where the reason is invisible - a loud refusal traded for a silent failure.
    ///
    /// THE GATE IS THE BEHAVIOUR, so both halves are asserted. A note printed on every bring-up is
    /// noise, and noise is how a reader stops reading the line that matters: a stack in a pod has not
    /// given anything up, and a SINGLE service under `--no-pod` has no peers to lose.
    #[test]
    fn the_no_pod_note_appears_only_when_a_peer_name_is_actually_lost() {
        let two = [svc("a", &["7001:8080"]), svc("b", &["7002:9090"])];
        let one = [svc("a", &["7001:8080"])];

        let note =
            no_pod_peer_names_note(&two, true).expect("two services under --no-pod lose peers");
        // IT USED TO REQUIRE "cannot reach each other at all". That was true when peer relays did
        // not exist and is false now: names resolve through per-service loopback aliases. What the
        // note must still carry is the ONE case relays cannot serve, because it is the only thing
        // left for a reader to act on.
        assert!(
            note.contains("share an internal port") && note.contains("not mutually reachable"),
            "the note must name the case relays cannot serve: {note}"
        );
        assert!(
            !note.contains("cannot reach each other at all"),
            "and it must not still claim peers are wholly unreachable: {note}"
        );
        // IT USED TO REQUIRE "127.0.0.1:PORT" HERE, as the thing to use instead. That advice was
        // false: a no-pod box's 127.0.0.1 is its own, and a port published to the host does not
        // reach a peer. The requirement is now the opposite, that the note does NOT offer it.
        assert!(
            !note.contains("has to be a published 127.0.0.1:PORT"),
            "the note must not offer a workaround that does not work: {note}"
        );

        assert!(
            no_pod_peer_names_note(&two, false).is_none(),
            "a stack in a pod has given nothing up"
        );
        assert!(
            no_pod_peer_names_note(&one, true).is_none(),
            "a single service has no peer to lose"
        );
        // IT MUST NOT PROMISE THE PAIRS "BELOW". The pairs are measured from the running services, so
        // on a stack that builds first they arrive minutes after this sentence: reported from a real
        // stack where the next line was a TensorFlow build and the reader concluded, correctly from
        // what was on screen, that nothing had been named. The note now travels WITH the pairs, and
        // this asserts the word that made the old placement a promise.
        assert!(
            !note.contains("named below"),
            "the note must not promise pairs 'below' when a build can sit between: {note}"
        );
    }

    /// THE ONE SERVICE `--no-pod` BRING-UP CANNOT ORDER MUST BE NAMED, BY NAME.
    ///
    /// Every other box is held at a pre-exec gate until its relays exist. A service with `restart:`
    /// is installed as a systemd unit instead and started by the manager, which inherits no
    /// descriptor from `up`, so nothing can hold it. MEASURED with one fixture and that line as the
    /// only variable, three runs each: as a consumer connecting at t=0 it got `NO-API` three of
    /// three with `restart:` and the peer's payload three of three without it.
    ///
    /// The three silences are asserted with the note, because a line printed on every bring-up is
    /// how a reader learns to skip the one that matters: a stack in a pod is ordered by the pod, a
    /// single service has no peer to be early for, and a stack where nothing sets `restart:` has
    /// nothing to say.
    #[test]
    fn a_restart_service_is_named_as_the_one_no_pod_cannot_order() {
        let plain = |name: &str| crate::compose::ComposeBox {
            name: name.to_string(),
            service: name.to_string(),
            ports: vec!["7001:8080".to_string()],
            ..Default::default()
        };
        let managed = |name: &str| crate::compose::ComposeBox {
            restart_always: true,
            ..plain(name)
        };

        let mixed = [plain("api"), managed("db")];
        let note = no_pod_restart_gate_note(&mixed, true)
            .expect("a `restart:` service under --no-pod is not held by the gate");
        assert!(
            note.contains("'db'") && !note.contains("'api'"),
            "the note must name the service that is not held, and only it: {note}"
        );
        assert!(
            note.contains("restart:"),
            "and the key that causes it, so the reader can act: {note}"
        );

        assert!(
            no_pod_restart_gate_note(&mixed, false).is_none(),
            "in a pod every service is ordered, `restart:` or not"
        );
        assert!(
            no_pod_restart_gate_note(&[managed("db")], true).is_none(),
            "a single service has no peer it could start ahead of"
        );
        assert!(
            no_pod_restart_gate_note(&[plain("api"), plain("db")], true).is_none(),
            "a stack where nothing sets `restart:` is fully ordered and has nothing to report"
        );
    }

    /// A SERVICE THAT DECLARES NOTHING IS RELAYED ON WHAT ITS IMAGE EXPOSES, which is how Docker
    /// behaves for the services a file never declares a port for (a `redis`, an `nginx`).
    ///
    /// MEASURED on a Jetson web stack whose `networks:` segregate, which selects the relay wiring:
    /// `cache` (redis, EXPOSE 6379) declared no port, got no relay, and both APIs and the worker got
    /// `Connection refused` from `cache:6379` while redis listened on `0.0.0.0:6379`.
    ///
    /// The EXPOSE set comes from the memo `image_exposed_ports` reads before the registry, so the
    /// test touches no network and no image store.
    #[test]
    fn a_mute_service_is_relayed_on_its_images_expose() {
        let _g = crate::env_guard();
        let tmp = std::env::temp_dir().join(format!("kern-relayports-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let memo = tmp.join("kern/expose");
        std::fs::create_dir_all(&memo).unwrap();
        crate::set_global_env("XDG_CACHE_HOME", &tmp);
        let image = "kern-test.invalid/redis-like:1";
        std::fs::write(
            memo.join(expose_memo_name(image)),
            format!("{image}\n6379/tcp\n"),
        )
        .unwrap();
        let svc = |name: &str, image: Option<&str>, expose: &[u16]| crate::compose::ComposeBox {
            name: name.to_string(),
            service: name.to_string(),
            image: image.map(str::to_string),
            expose: expose.iter().map(|p| (*p, false)).collect(),
            ..Default::default()
        };
        let cache = svc("cache", Some(image), &[]);
        // The service that declares nothing takes its image's EXPOSE.
        assert_eq!(relay_ports(&cache), vec![(6379, false)]);
        // A service that declares ports keeps exactly those: the relay cap is per stack, and the
        // file has already said what this one listens on.
        assert_eq!(
            relay_ports(&svc("cache", Some(image), &[9000])),
            vec![(9000, false)]
        );
        // A service on the same image that runs ITS OWN command (a worker, a `psql` client) is not
        // the image's process and takes none of its ports: it collided with the server's relay.
        let mut worker = svc("worker", Some(image), &[]);
        worker.command = vec!["sh".into(), "/w/worker.sh".into()];
        assert!(
            relay_ports(&worker).is_empty(),
            "a replaced command is not the image's server"
        );
        let mut wrapped = svc("wrapped", Some(image), &[]);
        wrapped.entrypoint = Some(vec!["redis-cli".into()]);
        assert!(
            relay_ports(&wrapped).is_empty(),
            "nor is a replaced entrypoint"
        );
        // An image kern cannot read contributes nothing, as before.
        assert!(relay_ports(&svc("x", Some("kern-test.invalid/unknown:1"), &[])).is_empty());
        assert!(relay_ports(&svc("x", None, &[])).is_empty());
        // And the note no longer names a service its peers CAN reach.
        let api = svc("api", None, &[8000]);
        let stack = [api, cache];
        let note = no_pod_undeclared_ports_note(&stack, true);
        crate::unset_global_env("XDG_CACHE_HOME");
        let _ = std::fs::remove_dir_all(&tmp);
        assert!(
            note.is_none(),
            "cache is reachable on its image's 6379, so nothing is mute: {note:?}"
        );
    }

    /// A SERVICE THAT DECLARES NO PORT CANNOT BE REACHED BY NAME, and that was discoverable only as
    /// `Connection refused` in a peer's log.
    ///
    /// Reported from a real stack. It catches people because `expose:` grants nothing in Docker and
    /// is barely written any more, and because kern IN A POD does not need it either: the requirement
    /// appears in exactly the mode where a compose file is most likely to have arrived unchanged.
    #[test]
    fn a_service_with_no_declared_port_is_named_at_config_time() {
        let svc = |name: &str, ports: &[&str]| crate::compose::ComposeBox {
            name: name.to_string(),
            service: name.to_string(),
            ports: ports.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        };
        let mixed = [svc("web", &["7001:8080"]), svc("db", &[])];
        let note = no_pod_undeclared_ports_note(&mixed, true)
            .expect("a service with no declared port must be named");
        assert!(
            note.contains("'db'") && !note.contains("'web'"),
            "it must name the mute service and only that one: {note}"
        );
        assert!(
            note.contains("declares no port"),
            "singular for one service: {note}"
        );

        // NOT IN A POD: the shared namespace makes the declaration moot, so the note would be noise.
        assert!(
            no_pod_undeclared_ports_note(&mixed, false).is_none(),
            "a pod stack does not need declared ports to resolve peers"
        );
        // AND NOT WHEN NOBODY DECLARES ANYTHING: a stack where no service declares a port is not one
        // whose peers were expected to talk. It is the MIXTURE that is a mistake.
        let silent = [svc("a", &[]), svc("b", &[])];
        assert!(
            no_pod_undeclared_ports_note(&silent, true).is_none(),
            "a stack that declares no ports at all is not making this mistake"
        );
        // Plural agreement, because the note names every one of them.
        let two_mute = [
            svc("web", &["7001:8080"]),
            svc("db", &[]),
            svc("cache", &[]),
        ];
        let plural = no_pod_undeclared_ports_note(&two_mute, true).expect("two mute services");
        assert!(
            plural.contains("declare no port")
                && plural.contains("'db'")
                && plural.contains("'cache'"),
            "plural, and both named: {plural}"
        );
    }

    /// THE REFUSAL NAMES THE SERVICES, and it used to name the boxes.
    ///
    /// By the time this check runs, `ComposeBox::name` is the BOX name - `<project>-<service>`, or a
    /// `container_name` verbatim - so the message quoted a name that does not appear in the file the
    /// reader is about to edit. Measured before the fix, on a file with `container_name` set:
    /// `services 'myapp-keycloak' and 'myapp-api' both listen on container port 8080/tcp`, for a
    /// file whose services are called `keycloak` and `api`.
    ///
    /// It is the same defect that made `compose ... config` print box names while its own comment
    /// claimed it printed service names, and that one cost a field report a wrong diagnosis.
    #[test]
    fn the_collision_message_names_the_services_the_file_declares() {
        let mut a = svc("myapp-keycloak", &["7080:8080"]);
        a.service = "keycloak".into();
        let mut b = svc("myapp-api", &["7212:8080"]);
        b.service = "api".into();
        let boxes = [a, b];

        // 1. THE CONTAINER-PORT refusal, which is the one the README now points a reader at: two
        //    services in one pod cannot both bind 8080 even though their host ports differ.
        let Err(Error::Compose(msg)) = check_pod_global_conflicts(&boxes, false) else {
            panic!("two services on container port 8080 must be refused before anything starts");
        };
        assert!(msg.contains("'keycloak'") && msg.contains("'api'"), "{msg}");
        assert!(
            !msg.contains("myapp-"),
            "the message must not quote the box name: {msg}"
        );

        // BOTH WAYS OUT, AND WHAT EACH COSTS. This message is the only place a reader meets the
        // choice, and it used to name `--no-pod` with no mention of the price: MEASURED, `getent
        // hosts db` answers `127.0.0.1 db db` in a pod and nothing under `--no-pod`. Sending someone
        // from a loud port collision into a silent name-resolution failure is not help, so the
        // refusal has to carry the trade rather than leave it in a document they are not reading.
        assert!(
            msg.contains("--no-pod") && msg.contains("port: "),
            "the refusal must name both ways out: {msg}"
        );
        // THIS CLAUSE HAS BEEN WRONG TWICE, IN OPPOSITE DIRECTIONS. It first said peers "no longer
        // resolve each other by name" and offered a published 127.0.0.1:PORT instead, which does not
        // reach a peer. It was then corrected to "cannot reach each other at all", true at the time.
        // Peer relays made that false in turn: names DO resolve now.
        //
        // What is true for THIS refusal specifically, and is what the assertion pins, is narrower and
        // more useful: the pair being refused shares a port, and a shared port is exactly what a relay
        // cannot carry, because the holder's own listener owns it. So --no-pod does not rescue this
        // pair even though it rescues others.
        assert!(
            msg.contains("works for this pair too, IF")
                && msg.contains("a wildcard listener owns every address on its port"),
            "the refusal must say that --no-pod MAY rescue this pair and on what it depends: {msg}"
        );
        // THE THIRD WORDING OF THIS CLAUSE, and each correction narrowed it. It first said peers
        // "no longer resolve by name" and offered a published 127.0.0.1:PORT, which reaches no peer.
        // It then said the pair "cannot reach each other at all", true before relays existed. It then
        // said kern would not even try, which was the conservative guess this feature has since
        // replaced with a measurement of what the services actually bound.
        assert!(
            msg.contains("measures which it is once the services are running"),
            "and it must attribute the answer to a measurement, not to a rule: {msg}"
        );
        // AND THE THIRD WAY OUT, which the first two versions of this message did not have because
        // the reasoning behind them was wrong. MEASURED: two SPECIFIC binds on different addresses
        // and one port do not conflict, only a wildcard bind takes the whole port. So a service
        // configured to bind 127.0.0.1 explicitly leaves the peer's alias free, and that is usually
        // a one-line config change against a port renumber that touches every caller.
        assert!(
            msg.contains("bind 127.0.0.1:8080") && msg.contains("rather than 0.0.0.0:8080"),
            "and it must offer the address change, not only the port change: {msg}"
        );
        assert!(
            !msg.contains("cannot reach each other at all"),
            "and must not carry the superseded blanket claim: {msg}"
        );
        assert!(
            !msg.contains("has to be a published"),
            "and it must not hand out a workaround that does not work: {msg}"
        );
        assert!(
            msg.contains("keeps resolving peers by service name"),
            "and what staying in the pod buys, so the two are comparable: {msg}"
        );

        // IT SPELLS THE EDIT RATHER THAN DESCRIBING IT: the service to change and a port to use,
        // so the line can be acted on without a second lookup. Verified separately that the edit
        // this dictates does clear the refusal.
        assert!(
            msg.contains("add `port: 8081` under service 'api'"),
            "the refusal must name the exact edit, not the shape of one: {msg}"
        );
        // AND PRICES IT HONESTLY. `PORT` is a convention: kern passes it, an image is free to read
        // its own variable, and for those images the two-line edit is two lines PLUS knowing which
        // variable. Quoting the cheaper number is the same defect this message exists to prevent.
        assert!(
            msg.contains("convention, not a contract"),
            "and it must not sell PORT as a guarantee: {msg}"
        );

        // 2. THE HOST-PORT refusal, same rule, different function - so fixing one and not the other
        //    would leave a reader chasing a name their file does not contain on half the failures.
        let mut c = svc("myapp-web", &["9000:80"]);
        c.service = "web".into();
        let mut d = svc("myapp-worker", &["9000:81"]);
        d.service = "worker".into();
        assert_collides(&[c, d], &["'web'", "'worker'"]);

        // A box that never went through the rename has an empty `service`, and there `name` IS the
        // service name: the message must still be able to say something.
        assert_collides(
            &[svc("web", &["1:80"]), svc("api", &["1:81"])],
            &["'web'", "'api'"],
        );
    }

    #[test]
    fn distinct_host_ports_are_fine() {
        let boxes = [svc("web", &["8080:80"]), svc("api", &["8081:80"])];
        assert!(check_port_collisions(&boxes).is_ok());
    }

    #[test]
    fn same_host_port_two_services_collides() {
        let boxes = [svc("a", &["9500:80"]), svc("b", &["9500:81"])];
        assert_collides(&boxes, &["'a'", "'b'", "9500/tcp"]);
    }

    #[test]
    fn different_protocol_same_port_is_fine() {
        // tcp/9000 and udp/9000 are independent bindings - NOT a collision.
        //
        // CONTRACT-level, not compose-reachable today: the compose parser strips `/tcp` and drops
        // non-TCP entries before they get here, so a `/udp` spec never reaches this function from a
        // real file (verified e2e - two `/udp` services start with NOTHING published). This covers the
        // function's own contract so the protocol dimension stays correct if kern gains UDP publish.
        let boxes = [svc("a", &["9000:80"]), svc("b", &["9000:80/udp"])];
        assert!(check_port_collisions(&boxes).is_ok());
    }

    #[test]
    fn wildcard_bind_subsumes_specific_ip() {
        // 0.0.0.0:9700 and 127.0.0.1:9700 both want the loopback port - overlap.
        let boxes = [
            svc("x", &["0.0.0.0:9700:80"]),
            svc("y", &["127.0.0.1:9700:81"]),
        ];
        assert_collides(&boxes, &["'x'", "'y'", "9700/tcp"]);
    }

    #[test]
    fn distinct_specific_ips_same_port_are_fine() {
        // Two DIFFERENT concrete addresses can both hold port 9800 - no overlap, no error.
        let boxes = [
            svc("x", &["127.0.0.1:9800:80"]),
            svc("y", &["192.168.1.5:9800:81"]),
        ];
        assert!(check_port_collisions(&boxes).is_ok());
    }

    #[test]
    fn intra_service_duplicate_is_caught() {
        // One service publishing the same host port twice would also fail at bind time - catch it here.
        let boxes = [svc("solo", &["9500:80", "9500:81"])];
        assert_collides(&boxes, &["'solo'", "more than once", "9500/tcp"]);
    }

    #[test]
    fn range_publish_overlap_is_caught() {
        // `8000-8002:8000-8002` expands to host ports 8000,8001,8002; a peer on 8001 collides on the
        // shared port even though the two specs aren't textually equal.
        let boxes = [
            svc("range", &["8000-8002:8000-8002"]),
            svc("peer", &["8001:81"]),
        ];
        assert_collides(&boxes, &["'range'", "'peer'", "8001/tcp"]);
    }

    #[test]
    fn an_unparseable_spec_is_refused_as_invalid_and_never_as_a_collision() {
        // REFUSED BEFORE ANY BOX, as Docker refuses the file. It used to be left for the per-box start,
        // so `up` created the pod, the box died on `kern -p`'s usage line and the pod was removed
        // again. It must still never read as a collision with a well-formed neighbour.
        let boxes = [svc("bad", &["not-a-port"]), svc("ok", &["8080:80"])];
        let m = check_port_collisions(&boxes)
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(m.contains("bad: invalid port 'not-a-port'"), "{m}");
        assert!(!m.contains("both publish"), "{m}");
    }

    // ---- extreme / adversarial edge cases ----------------------------------------------------

    #[test]
    fn nothing_to_check_is_ok() {
        // No services at all, and services with an empty `ports:` list. Must not panic or false-positive.
        assert!(check_port_collisions(&[]).is_ok());
        let boxes = [svc("quiet", &[]), svc("also_quiet", &[])];
        assert!(check_port_collisions(&boxes).is_ok());
    }

    #[test]
    fn partially_overlapping_ranges_collide_on_the_shared_port() {
        // 8000-8005 and 8003-8008 share 8003..8005. The specs are textually different and neither is a
        // subset of the other - only real expansion catches this.
        let boxes = [
            svc("lo", &["8000-8005:8000-8005"]),
            svc("hi", &["8003-8008:8003-8008"]),
        ];
        assert_collides(&boxes, &["'lo'", "'hi'"]);
    }

    #[test]
    fn adjacent_ranges_do_not_collide() {
        // Off-by-one boundary in the OTHER direction: 8000-8004 then 8005-8009 touch but never overlap.
        let boxes = [
            svc("lo", &["8000-8004:8000-8004"]),
            svc("hi", &["8005-8009:8005-8009"]),
        ];
        assert!(check_port_collisions(&boxes).is_ok());
    }

    #[test]
    fn max_range_boundary() {
        // `ports::parse` caps a single spec at MAX_RANGE (1024). At the cap the spec expands and a peer
        // inside it collides; one PAST the cap is rejected by the parser, so it is refused as an invalid
        // spec - NOT reported as a collision from a spec that will never bind.
        let at_cap = [svc("big", &["1-1024:1-1024"]), svc("peer", &["512:80"])];
        assert_collides(&at_cap, &["'big'", "'peer'", "512/tcp"]);
        let past_cap = [svc("huge", &["1-1025:1-1025"]), svc("peer", &["512:80"])];
        let m = check_port_collisions(&past_cap)
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(
            m.contains("huge: invalid port '1-1025:1-1025'") && !m.contains("both publish"),
            "{m}"
        );
    }

    #[test]
    fn port_number_boundaries() {
        // The extremes of the valid range (1 and 65535) are ordinary ports to the checker.
        assert_collides(
            &[svc("a", &["1:1"]), svc("b", &["1:2"])],
            &["1/tcp", "'a'", "'b'"],
        );
        assert_collides(
            &[svc("a", &["65535:1"]), svc("b", &["65535:2"])],
            &["65535/tcp", "'a'", "'b'"],
        );
        // Adjacent extremes don't collide.
        assert!(check_port_collisions(&[svc("a", &["65534:1"]), svc("b", &["65535:1"])]).is_ok());
    }

    #[test]
    fn ipv6_binds_collide_within_their_family_only() {
        // A default bind is BOTH families (Docker's), so it collides with an explicit `[::]`; an
        // explicit `0.0.0.0` and an explicit `[::]` are two listeners that never meet (IPv6-only).
        assert_collides(
            &[svc("a", &["8090:80"]), svc("b", &["[::]:8090:81"])],
            &["8090/tcp", "'a'", "'b'"],
        );
        assert!(check_port_collisions(&[
            svc("a", &["0.0.0.0:8091:80"]),
            svc("b", &["[::]:8091:81"])
        ])
        .is_ok());
        assert_collides(
            &[svc("a", &["[::1]:8092:80"]), svc("b", &["[::]:8092:81"])],
            &["8092/tcp"],
        );
    }

    #[test]
    fn explicit_tcp_equals_default_tcp() {
        // `8080:80` and `8080:80/tcp` are the SAME protocol - a spelling difference must not hide the clash.
        let boxes = [svc("a", &["8080:80"]), svc("b", &["8080:81/tcp"])];
        assert_collides(&boxes, &["8080/tcp", "'a'", "'b'"]);
    }

    #[test]
    fn protocol_suffix_is_case_insensitive() {
        // `ports::parse` accepts `/UDP`; two udp mappings spelled differently still collide, and a
        // `/UDP` mapping still does NOT collide with tcp on the same port. CONTRACT-level like
        // `different_protocol_same_port_is_fine` - compose strips the proto before this point.
        assert_collides(
            &[svc("a", &["9000:80/udp"]), svc("b", &["9000:81/UDP"])],
            &["9000/udp"],
        );
        assert!(
            check_port_collisions(&[svc("a", &["9000:80/UDP"]), svc("b", &["9000:81"])]).is_ok()
        );
    }

    #[test]
    fn wildcard_twice_collides() {
        // Two services BOTH on 0.0.0.0 for the same port - the wildcard-vs-wildcard branch.
        let boxes = [
            svc("a", &["0.0.0.0:9100:80"]),
            svc("b", &["0.0.0.0:9100:81"]),
        ];
        assert_collides(&boxes, &["9100/tcp", "'a'", "'b'"]);
    }

    #[test]
    fn wildcard_arriving_second_still_collides() {
        // Order matters to the implementation (the wildcard may be inserted before OR after the specific
        // address), so cover both directions: specific-then-wildcard, and wildcard-then-specific.
        assert_collides(
            &[
                svc("spec", &["127.0.0.1:9200:80"]),
                svc("wild", &["0.0.0.0:9200:81"]),
            ],
            &["9200/tcp", "'spec'", "'wild'"],
        );
        assert_collides(
            &[
                svc("wild", &["0.0.0.0:9300:80"]),
                svc("spec", &["127.0.0.1:9300:81"]),
            ],
            &["9300/tcp", "'wild'", "'spec'"],
        );
    }

    #[test]
    fn wildcard_collides_with_a_far_away_specific_address() {
        // 0.0.0.0 subsumes EVERY address, not just loopback: a LAN-bound peer conflicts too.
        let boxes = [
            svc("lan", &["192.168.1.5:9400:80"]),
            svc("wild", &["0.0.0.0:9400:81"]),
        ];
        assert_collides(&boxes, &["'lan'", "'wild'"]);
    }

    /// A BARE SPEC IS THE WILDCARD NOW, AND IT STILL COLLIDES WITH AN EXPLICIT LOOPBACK.
    ///
    /// The default moved from `127.0.0.1` to `0.0.0.0` (Docker's), so the two used to collide by
    /// being the SAME address and now collide by the wildcard owning every address on the port. The
    /// outcome must not change: the checker exists to agree with the real bind, and a bare `9500:80`
    /// that no longer clashed with `127.0.0.1:9500:81` would let a stack past preflight and fail at
    /// bind time, which is the failure this check was written to move earlier.
    #[test]
    fn a_bare_spec_is_the_wildcard_and_still_collides_with_an_explicit_loopback() {
        let boxes = [
            svc("bare", &["9500:80"]),
            svc("explicit", &["127.0.0.1:9500:81"]),
        ];
        assert_collides(&boxes, &["'bare'", "'explicit'", "9500/tcp"]);
        // And in the other order, because the wildcard arm is asymmetric in the implementation.
        let boxes = [
            svc("explicit", &["127.0.0.1:9501:81"]),
            svc("bare", &["9501:80"]),
        ];
        assert_collides(&boxes, &["'explicit'", "'bare'", "9501/tcp"]);
    }

    #[test]
    fn intra_service_wildcard_duplicate_names_the_service_once() {
        // Same service, same wildcard port twice: the message must say "more than once" (not name the
        // service twice as if there were two culprits).
        let boxes = [svc("solo", &["0.0.0.0:9600:80", "0.0.0.0:9600:81"])];
        match check_port_collisions(&boxes) {
            Err(Error::Compose(m)) => {
                assert!(m.contains("more than once"), "got {m:?}");
                assert!(
                    !m.contains("and 'solo'"),
                    "should not read as two services: {m:?}"
                );
            }
            other => panic!("expected a collision, got {other:?}"),
        }
    }

    #[test]
    fn many_services_no_collision_is_linear_not_quadratic() {
        // REGRESSION GUARD. A single `-p` may expand to 1024 ports, so a legal stack of ranges reaches
        // tens of thousands of mappings. The pairwise version of this check measured 10.5 s on exactly
        // this shape (40 services) before any box started; bucketing makes it milliseconds. Distinct
        // bind IPs mean there is NO collision, so the scan cannot exit early - the worst case.
        let boxes: Vec<_> = (0..40)
            .map(|i| {
                svc(
                    &format!("s{i}"),
                    &[&format!("10.0.{}.{}:1-1024:1-1024", i / 256, i % 256)],
                )
            })
            .collect();
        let t0 = std::time::Instant::now();
        assert!(
            check_port_collisions(&boxes).is_ok(),
            "distinct IPs never collide"
        );
        let dt = t0.elapsed();
        // Generous ceiling (the quadratic form took ~10.5 s here, ~260x this bound) so the test is a
        // real signal on slow CI rather than a flake.
        assert!(
            dt < std::time::Duration::from_secs(2),
            "41k-mapping check should be milliseconds, took {dt:?} - did the pairwise scan come back?"
        );
    }

    #[test]
    fn collision_is_reported_deterministically() {
        // HashMap iteration order is randomized per process, but the SCAN walks services and specs in
        // file order, so the reported pair must be stable - a flaky error message would be a UX bug and
        // would make the e2e tests non-reproducible. Same input, same message, every time.
        let boxes = [
            svc("first", &["7000:80"]),
            svc("second", &["7000:81"]),
            svc("third", &["7000:82"]),
        ];
        let msg = match check_port_collisions(&boxes) {
            Err(Error::Compose(m)) => m,
            other => panic!("expected a collision, got {other:?}"),
        };
        for _ in 0..64 {
            match check_port_collisions(&boxes) {
                Err(Error::Compose(m)) => assert_eq!(m, msg, "message must be stable"),
                other => panic!("expected a collision, got {other:?}"),
            }
        }
        // And it names the FIRST conflicting pair in file order, not an arbitrary one.
        assert!(
            msg.contains("'first'") && msg.contains("'second'") && !msg.contains("'third'"),
            "should report the earliest pair: {msg:?}"
        );
    }

    #[test]
    fn every_spec_of_a_service_is_checked_not_just_the_first() {
        // A service's LAST port must be checked too (an early-exit bug would pass the first spec only).
        let boxes = [
            svc("multi", &["7100:80", "7101:81", "7102:82"]),
            svc("late", &["7102:83"]),
        ];
        assert_collides(&boxes, &["'multi'", "'late'", "7102/tcp"]);
    }

    #[test]
    fn every_malformed_spec_is_refused_together_and_by_name() {
        // A malformed spec is refused BEFORE anything starts, in `up` as in `config`, and every one of
        // them in the same refusal: fixing them one error per run is a poor loop. An address that is
        // not one is named in Docker's words (`invalid IP address: ...`).
        let boxes = [
            svc("a", &["bogus:spec:here:too", "7200:80"]),
            svc("b", &["7200:81", "nope"]),
        ];
        let Err(e) = check_port_collisions(&boxes) else {
            panic!("malformed specs must be refused");
        };
        let m = e.to_string();
        assert!(
            m.contains("2 invalid port spec(s)")
                && m.contains("a: port 'bogus:spec:here:too' - invalid IP address: bogus:spec")
                && m.contains("b: invalid port 'nope'"),
            "{m}"
        );
    }
}

/// `kern stop --all` used to delete EVERY `kern-*.service` in the user's unit directory, because it
/// identified its own persistent boxes by file name. A unit the user wrote by hand was removed by an
/// unrelated `stop --all` - including the one `kern compose … systemd` tells them to write, which is
/// named exactly that way. Ownership is now read from the file, and these tests pin both marks.
#[cfg(test)]
mod managed_unit_ownership {
    use crate::commands::*;

    fn write(dir: &std::path::Path, name: &str, body: &str) -> std::path::PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, body).expect("test fixture");
        p
    }

    #[test]
    fn the_managed_systemd_unit_disables_systemds_start_rate_limit() {
        // REGRESSION: a persistent box's generated unit sets `Restart=always` + `RestartSec=1`. It MUST
        // also set `StartLimitIntervalSec=0`, or systemd's default (`StartLimitBurst=5` in 10s) leaves
        // the unit `failed` after a fast crash-loop - which with `RestartSec=1` happens in ~5s - and
        // `--restart always` then SILENTLY stops restarting, breaking the "restart on any exit,
        // indefinitely" contract and the up-for-days reliability this path exists for. Asserted on the
        // source because the unit is written to a FILE (a side effect), not returned, so there is no
        // value to assert without a `systemd` on the runner. Needle built via `concat!` so this test's
        // own text is not what it counts. Reads `start.rs`, where the unit writer lives: when the verbs
        // moved out of `mod.rs` this test FAILED with the needle missing rather than passing on an
        // empty search, which is the property a source-reading contract has to have.
        let src = include_str!("start.rs");
        let needle = concat!("StartLimitIntervalSec", "=0\\n\\n");
        assert!(
            src.contains(needle),
            "the managed systemd unit must carry StartLimitIntervalSec=0 before the [Service] section"
        );
    }

    #[test]
    fn persistent_supervision_falls_back_to_in_process_without_systemd() {
        use crate::commands::persistent_supervision;
        // (detached, persistent, has_pod, systemd_present) -> (use_systemd_unit, in_process_restart_always)
        // Standalone persistent + a systemd --user manager: systemd supervises (reboot-survival).
        assert_eq!(
            persistent_supervision(true, true, false, true),
            (true, false)
        );
        // Standalone persistent + NO systemd: THE FIX - fall back to the in-process supervisor so the box
        // still runs and restarts on any exit. Before this it errored on the unit install and never ran.
        assert_eq!(
            persistent_supervision(true, true, false, false),
            (false, true)
        );
        // A pod member is ALWAYS in-process, regardless of systemd (it needs the holder's namespace).
        assert_eq!(
            persistent_supervision(true, true, true, true),
            (false, true)
        );
        assert_eq!(
            persistent_supervision(true, true, true, false),
            (false, true)
        );
        // Not persistent (`on-failure`/`no`): neither always-path (on-failure is its own capped loop).
        assert_eq!(
            persistent_supervision(true, false, false, false),
            (false, false)
        );
        // Foreground persistent (rejected upstream): no systemd unit, no in-process always here either.
        assert_eq!(
            persistent_supervision(false, true, false, true),
            (false, false)
        );
    }

    #[test]
    fn only_units_kern_wrote_are_claimed() {
        let dir = std::env::temp_dir().join(format!("kern-unit-own-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("test fixture");

        // Written by kern today: carries the explicit marker.
        let marked = write(
            &dir,
            "kern-api.service",
            "[Unit]\nDescription=kern box api\nX-KernManagedBox=api\n[Service]\nExecStart=/bin/true\n",
        );
        assert!(is_kern_managed_unit(&marked));

        // Written by an OLDER kern: no marker, but the description kern has always used. It must stay
        // claimable, or upgrading would strand every already-installed persistent box.
        let legacy = write(
            &dir,
            "kern-old.service",
            "[Unit]\nDescription=kern box old\n[Service]\nExecStart=/bin/true\n",
        );
        assert!(is_kern_managed_unit(&legacy));

        // The unit `kern compose … systemd` emits: same NAME shape, not kern's to delete.
        let stack = write(
            &dir,
            "kern-web.service",
            "[Unit]\nDescription=kern compose stack web\n[Service]\nExecStart=/usr/bin/kern compose /srv/x.yml up\n",
        );
        assert!(
            !is_kern_managed_unit(&stack),
            "a stack unit is the user's file"
        );

        // Someone else's unit that happens to start with `kern-`.
        let stranger = write(
            &dir,
            "kern-backup.service",
            "[Unit]\nDescription=nightly backup\n[Service]\nExecStart=/usr/local/bin/backup\n",
        );
        assert!(!is_kern_managed_unit(&stranger));

        // Unreadable or absent: not ours. Never delete what cannot be verified.
        assert!(!is_kern_managed_unit(&dir.join("does-not-exist.service")));

        // Binary rubbish under a kern-ish name: not ours, and no panic.
        let binary = dir.join("kern-bin.service");
        std::fs::write(&binary, [0xff_u8, 0xfe, 0x00, 0x01]).expect("test fixture");
        assert!(!is_kern_managed_unit(&binary));

        // A marker buried in a huge file is still found up to the read cap, and beyond it the answer
        // is the safe one rather than a long read.
        let big = dir.join("kern-big.service");
        let mut body = String::from("[Unit]\nX-KernManagedBox=big\n");
        body.push_str(&"# padding\n".repeat(200));
        std::fs::write(&big, &body).expect("test fixture");
        assert!(is_kern_managed_unit(&big));

        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// A verb the parser accepts but that neither the help nor the usage message names is a verb that
/// does not exist for the reader. `systemd` was exactly that, because the list was written by hand
/// in three places. There is one list now, and these tests anchor it from both sides.
#[cfg(test)]
mod compose_verbs_are_one_list {
    use crate::commands::*;

    #[test]
    fn every_listed_verb_parses_and_every_parsed_verb_is_listed() {
        let help = compose_verbs_help();
        for (name, action) in COMPOSE_VERBS {
            assert_eq!(
                ComposeAction::from_verb(name),
                Some(*action),
                "'{name}' e' in elenco ma il parser non lo accetta"
            );
            assert!(
                help.split('|').any(|v| v == *name),
                "'{name}' is accepted but does not appear in the help text: {help}"
            );
        }
        // The text must not announce anything the parser refuses.
        for v in help.split('|') {
            assert!(
                ComposeAction::from_verb(v).is_some(),
                "the help text announces '{v}', which the parser does not accept"
            );
        }
        // No duplicates: two entries with the same name would make the second unreachable.
        let mut names: Vec<&str> = COMPOSE_VERBS.iter().map(|(n, _)| *n).collect();
        let total = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(
            names.len(),
            total,
            "un verbo compare due volte in COMPOSE_VERBS"
        );
    }

    #[test]
    fn an_unknown_verb_is_refused_rather_than_guessed() {
        for bad in ["", "UP", "upp", "systemctl", "--up", "up "] {
            assert!(
                ComposeAction::from_verb(bad).is_none(),
                "'{bad}' non deve essere interpretato come un verbo"
            );
        }
    }
}

/// The graceful stop waited out the whole grace period even when the box's init could not receive
/// the signal: a namespace PID 1 discards signals it has no handler for, so a `sleep` never dies of
/// SIGTERM. `kern stop` took 9013 ms instead of 2, and a `compose down` of four services would have
/// been 36 seconds.
#[cfg(test)]
mod stop_does_not_wait_for_the_impossible {
    use crate::commands::*;

    #[test]
    fn a_signal_the_init_cannot_catch_is_not_waited_for() {
        // This test process has a real SigCgt mask: whatever it holds, the function must read it
        // without panicking and answer consistently with /proc.
        let me = std::process::id() as i32;
        let status = std::fs::read_to_string(format!("/proc/{me}/status")).unwrap_or_default();
        let mask = status
            .lines()
            .find_map(|l| l.strip_prefix("SigCgt:"))
            .and_then(|v| u64::from_str_radix(v.trim(), 16).ok())
            .unwrap_or(0);
        for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGUSR1] {
            let expected = mask & (1u64 << (sig - 1)) != 0;
            assert_eq!(
                init_catches_signal(me, sig),
                expected,
                "the verdict for signal {sig} must match SigCgt in /proc"
            );
        }
    }

    #[test]
    fn an_unknown_process_stays_on_the_patient_path() {
        // Not knowing must mean WAIT, not kill early: erring that way costs a wait, erring the
        // other way would cut a real shutdown in half.
        assert!(init_catches_signal(0, libc::SIGTERM), "invalid pid");
        assert!(init_catches_signal(-1, libc::SIGTERM), "negative pid");
        assert!(
            init_catches_signal(i32::MAX, libc::SIGTERM),
            "pid that does not exist: /proc unreadable, so we wait"
        );
        // A signal number out of range must not shift the bit past the mask.
        let me = std::process::id() as i32;
        assert!(init_catches_signal(me, 0));
        assert!(init_catches_signal(me, 65));
        assert!(init_catches_signal(me, -5));
    }
}

#[cfg(test)]
mod uninstall_only_removes_what_kern_installed {
    use crate::commands::*;

    #[test]
    fn only_the_file_an_installer_placed_is_this_verbs_to_delete() {
        // Identity, not path text: these need to be REAL files, which is the point. The previous version
        // of this test passed paths that did not exist and passed against string comparison, which is
        // exactly what let a symlinked install go unremoved.
        let base = std::env::temp_dir().join(format!("kern-inst-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let home = base.join("home");
        std::fs::create_dir_all(home.join(".local/bin")).unwrap();
        std::fs::create_dir_all(base.join("pkg")).unwrap();
        std::fs::create_dir_all(base.join("src/target/release")).unwrap();

        // 1. What an installer produces: a real binary at the install path.
        let installed = home.join(".local/bin/kern");
        std::fs::write(&installed, b"#!/bin/sh\n").unwrap();
        assert!(
            is_installed_binary(&installed, &home),
            "a binary at the install path must be removable"
        );

        // 2. A PACKAGED install: the install path is a symlink into a library directory, and
        // `current_exe()` hands us the resolved target. String comparison answered false here and
        // refused to remove a legitimate install; identity answers true.
        let real = base.join("pkg/kern");
        std::fs::write(&real, b"#!/bin/sh\n").unwrap();
        std::fs::remove_file(&installed).unwrap();
        std::os::unix::fs::symlink(&real, &installed).unwrap();
        assert!(
            is_installed_binary(&real, &home),
            "a symlinked install must still be recognised through its target"
        );

        // 3. What nobody asked us to touch: a build in a source tree, and a copy somebody placed by hand.
        let build = base.join("src/target/release/kern");
        std::fs::write(&build, b"#!/bin/sh\n").unwrap();
        assert!(
            !is_installed_binary(&build, &home),
            "a source-tree build must survive uninstall run from that tree"
        );
        let opt = base.join("pkg/kern-copy");
        std::fs::write(&opt, b"#!/bin/sh\n").unwrap();
        assert!(
            !is_installed_binary(&opt, &home),
            "a hand-placed copy is not an installation"
        );

        // 4. Another user's home is not this home.
        let other = base.join("other-home");
        std::fs::create_dir_all(other.join(".local/bin")).unwrap();
        let theirs = other.join(".local/bin/kern");
        std::fs::write(&theirs, b"#!/bin/sh\n").unwrap();
        assert!(
            !is_installed_binary(&theirs, &home),
            "another user's install is not ours to delete"
        );

        // 5. A path that does not exist cannot be identified, so it is not removable.
        assert!(!is_installed_binary(&base.join("gone"), &home));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_hardlinked_blob_is_counted_once_and_a_symlink_is_never_followed_out_of_the_tree() {
        let base = std::env::temp_dir().join(format!("kern-uninst-sz-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("sub")).unwrap();
        std::fs::write(base.join("blob"), vec![0u8; 65536]).unwrap();
        let one = dir_bytes(&base);
        assert!(
            one >= 65536,
            "a 64 KiB file must account for at least its bytes, got {one}"
        );

        // The layer store hardlinks a blob shared between two images. Removing the tree frees those
        // blocks ONCE, so counting them twice would overstate what the user gets back - which is
        // exactly what this reported on a real cache before the fix (5.22 GiB claimed, 3.38 freed).
        std::fs::hard_link(base.join("blob"), base.join("sub/same-blob")).unwrap();
        assert_eq!(
            dir_bytes(&base),
            one,
            "a second link to the same inode must add nothing"
        );

        // A symlink pointing anywhere contributes 0: removal does not follow it either.
        std::os::unix::fs::symlink("/usr", base.join("link")).unwrap();
        assert_eq!(dir_bytes(&base), one, "a symlink must not be counted");

        // An unreadable or absent subtree contributes 0 rather than aborting the whole plan.
        assert_eq!(dir_bytes(&base.join("does-not-exist")), 0);
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod config_verbs_are_defined_in_one_place {
    use crate::commands::*;

    #[test]
    fn a_verb_the_dispatch_does_not_know_is_an_error_not_a_silent_listing() {
        // The parser refuses an unknown verb first, so this is defence in depth against the two lists
        // drifting: a verb added there without a case here must fail loudly, because listing the
        // profiles and exiting 0 is indistinguishable from success.
        for stranger in ["show", "inspect", "ls", "", "LIST"] {
            let e = config_cmd(stranger, false, false);
            assert!(
                matches!(e, Err(Error::Usage(u)) if u == CONFIG_USAGE),
                "config_cmd({stranger:?}) must be a usage error, got {e:?}"
            );
        }
    }

    #[test]
    fn the_usage_string_names_every_verb_the_parser_accepts() {
        // The one place the verb set is written must actually list what works, or the error message
        // sends the reader to a verb that does not exist (or hides one that does).
        for verb in ["list", "add", "rm", "edit", "setup", "probe", "clear"] {
            assert!(
                CONFIG_USAGE.contains(verb),
                "the usage string does not mention `{verb}`: {CONFIG_USAGE}"
            );
        }
    }
}

/// `--plan` must preview every kind of profile a box can carry, not the one that was implemented
/// first.
///
/// It reported `vgpio:` device grants and nothing else, so a box attached to a CPU cap, a device and
/// a scratch disk previewed one of the three. The comment justifying the vgpio case said it exactly:
/// a preview that lists three mounts while saying nothing about `/dev/i2c-5` is not a preview of what
/// will be created. A 256M ceiling and a 48M disk are no different.
///
/// Asserted on the FUNCTION BODY rather than on behaviour because the output goes to stdout and the
/// resolvers need a config file on disk; the shape is what regresses when a fourth kind is added or
/// a third is dropped. Scoped to the body so this test's own text cannot satisfy it.
#[cfg(test)]
mod the_plan_previews_every_profile_kind {
    /// A preview that reports a profile it cannot attach has to EXIT saying so.
    ///
    /// Measured before this existed: `kern box … --config <file> vcpu:nope --plan` printed
    /// `cannot attach: no [[vcpu]] profile named 'nope'` and exited 0, on all three families, while
    /// the same command without `--plan` exited 1. A script running `--plan && launch` therefore
    /// proceeded to a launch the preview had already established could not happen, and a pipeline
    /// gating on the preview learned nothing from it.
    ///
    /// The control is the second half: a profile that DOES resolve, and a plan with no profiles at
    /// all, must both stay `Ok`. Without them a `box_plan` that always failed would pass the first
    /// assertion.
    #[test]
    fn a_plan_that_cannot_attach_a_profile_exits_saying_so() {
        let _g = crate::env_guard();
        let dir = std::env::temp_dir().join(format!("kern-plan-rc-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let toml = dir.join("kern.toml");
        let _ = std::fs::write(
            &toml,
            "[kern]\nconfig_version = 1\n[[cpu]]\nid = \"cpu:0\"\n\
             [[vcpu]]\nname = \"real\"\nbackend = \"cpu:0\"\ncpus = 1\n",
        );
        let path = toml.to_string_lossy().into_owned();

        for missing in ["vcpu:nope", "vgpio:nope", "vdisk:nope"] {
            let r = crate::commands::start::box_plan(
                "planrc",
                &[missing.to_string()],
                Some(&path),
                None,
                None,
            );
            assert!(
                r.is_err(),
                "`--plan` with {missing} must not exit 0: the launch carrying it would fail"
            );
        }

        // Two broken profiles are ONE error naming both, not the first one found: an operator fixing
        // a configuration wants every problem in one pass.
        let two = crate::commands::start::box_plan(
            "planrc",
            &["vcpu:nope".to_string(), "vdisk:nope".to_string()],
            Some(&path),
            None,
            None,
        );
        match two {
            Err(crate::error::Error::Cli(m)) => assert!(
                m.contains('2'),
                "the error must count both refusals, it says: {m}"
            ),
            other => panic!("two broken profiles must produce one counted error, got {other:?}"),
        }

        assert!(
            crate::commands::start::box_plan(
                "planrc",
                &["vcpu:real".to_string()],
                Some(&path),
                None,
                None
            )
            .is_ok(),
            "a profile that resolves must leave the plan Ok"
        );
        assert!(
            crate::commands::start::box_plan("planrc", &[], Some(&path), None, None).is_ok(),
            "a plan with no profiles at all must be Ok"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn all_three_kinds_are_picked_and_resolved() {
        // `start.rs`, where `box_plan` lives since the verbs moved out of `mod.rs`. That move made this
        // test panic on the `else` below rather than silently pass, which is why it is written that way.
        let src = include_str!("start.rs");
        let Some(start) = src.find("pub fn box_plan") else {
            panic!("box_plan is gone; this contract test cannot find what it guards");
        };
        let body = &src[start..];
        let Some(end) = body.find("\n}\n") else {
            panic!("cannot find the end of box_plan");
        };
        let body = &body[..end];

        for kind in ["vcpu:", "vgpio:", "vdisk:"] {
            assert!(
                body.contains(&format!("pick(\"{kind}\")")),
                "box_plan no longer picks {kind} profiles out of the attached list, so a box \
                 carrying one previews without it"
            );
        }
        for resolver in ["resolve_vcpu", "resolve_vgpio", "resolve_vdisk"] {
            assert!(
                body.contains(resolver),
                "box_plan no longer calls {resolver}, so that kind is either unreported or \
                 reported from the raw config instead of the resolved values the launch uses"
            );
        }
        // Each kind must also report a failure to attach HERE rather than at launch, which is the
        // whole reason the plan resolves instead of printing the profile names back.
        // The FORMAT string, not the phrase: the doc comment above the function also contains
        // "cannot attach", and counting that made the first version of this assertion read 4.
        assert_eq!(
            body.matches("cannot attach: {e}").count(),
            3,
            "every kind must say why it cannot attach at PLAN time rather than at launch; found a \
             different number of Err arms that print it"
        );
    }
}

// ── `kern config setup`: the generated file, and the measurements it carries ──────────────────────
//
// This generator had NO tests at all, which is how it came to emit a `device` naming a disk that
// does not hold the path beside it. It is the file every new user starts from, so what follows
// asserts the file rather than the helpers: the helpers are also asserted, but a green helper and a
// generated file nobody parses is the shape of the gap that was there.

/// A host description with nothing measured, as the starting point for the cases below.
fn blank_host() -> super::HostInv {
    super::HostInv {
        ncpu: 0,
        ram_bytes: None,
        root_total: None,
        root_dev: None,
        disks: Vec::new(),
        gpiochips: Vec::new(),
        i2c: Vec::new(),
        spi: Vec::new(),
    }
}

/// Generate for `h`, parse the result, and return the over-budget rows it triggers.
///
/// PARSED AND CHECKED, NOT PATTERN-MATCHED. Asserting that the text contains `memory = ` proves the
/// generator printed something; it does not prove the value is one this project's parser accepts,
/// and the first draft of this work emitted `31.2G`, which the parser refuses. So the assertion goes
/// through the real parser and then through the real over-budget table.
fn generated(h: &super::HostInv) -> (String, Vec<crate::commands::OverBudget>) {
    let text = super::tailored_kern_toml(h);
    let cfg = match crate::config::parse(&text) {
        Ok(c) => c,
        Err(e) => panic!("the generated config does not parse: {e}\n---\n{text}"),
    };
    let rows = crate::commands::over_declared_budget(&cfg);
    (text, rows)
}

/// THE FILE `config setup` WRITES MUST PASS THE CHECK `kern validate` RUNS, ON EVERY HOST SHAPE.
///
/// Not "must parse": must trigger ZERO rows of the over-budget table. A generator whose output warns
/// about itself teaches a new user that kern's own output is noise, and it is the same defect as a
/// command emitting config its own validator turns down.
///
/// The shapes below are the ones where a constant would have been wrong. The 512 MiB board is not
/// hypothetical: it is the class of machine the GPIO half of this tool exists for, and a hard-coded
/// `memory = "512 MB"` on it declared a profile as large as the whole machine.
#[test]
fn the_generated_config_never_overruns_the_budgets_it_declares() {
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * MIB;
    for (what, h) in [
        (
            "a 28-core desktop",
            super::HostInv {
                ncpu: 28,
                ram_bytes: Some(33_464_061_952),
                root_total: Some(982_224_297_984),
                ..blank_host()
            },
        ),
        (
            "a 512 MiB single-board computer",
            super::HostInv {
                ncpu: 4,
                ram_bytes: Some(512 * MIB),
                root_total: Some(4 * GIB),
                ..blank_host()
            },
        ),
        (
            "a board with less RAM than the old constant",
            super::HostInv {
                ncpu: 1,
                ram_bytes: Some(64 * MIB),
                root_total: Some(128 * MIB),
                ..blank_host()
            },
        ),
        (
            "a card smaller than the example volume",
            super::HostInv {
                ncpu: 2,
                ram_bytes: Some(GIB),
                root_total: Some(200 * MIB),
                ..blank_host()
            },
        ),
        (
            "a host where nothing could be measured",
            super::HostInv {
                ncpu: 8,
                ..blank_host()
            },
        ),
        (
            "one core, one byte of RAM, one byte of disk",
            super::HostInv {
                ncpu: 1,
                ram_bytes: Some(1),
                root_total: Some(1),
                ..blank_host()
            },
        ),
        (
            "a host at the top of the range",
            super::HostInv {
                ncpu: 1024,
                ram_bytes: Some(u64::MAX),
                root_total: Some(u64::MAX),
                ..blank_host()
            },
        ),
    ] {
        let (text, rows) = generated(&h);
        assert!(
            rows.is_empty(),
            "{what}: the generated config warns about itself: {:?}\n---\n{text}",
            rows.iter()
                .map(|r| format!("{} {} {} > {}", r.family, r.field, r.asked, r.declared))
                .collect::<Vec<_>>()
        );
    }
}

/// AND THE CHECK IT PASSES IS AWAKE.
///
/// The case above is an assertion of ABSENCE, which is green against a table that never fires and
/// against a generator that emits nothing at all. This drives the same table with a config that does
/// overrun, so a silent table fails here first.
#[test]
fn the_over_budget_table_that_case_relies_on_is_not_asleep() {
    let cfg = crate::config::parse(
        "[[cpu]]\nid = \"cpu:0\"\ncores = 2.0\nmemory = \"1g\"\n\
         [[vcpu]]\nname = \"x\"\nbackend = \"cpu:0\"\ncpus = 99\nmemory = \"64g\"\n",
    )
    .expect("the control config parses");
    let rows = crate::commands::over_declared_budget(&cfg);
    assert_eq!(
        rows.len(),
        2,
        "a profile asking 99 cores and 64G of a 2-core 1G backend must raise both rows"
    );
}

/// EVERY MEASURED FIGURE MUST BE READ BACK BY THE PARSER, AS THE NUMBER THAT WAS MEASURED.
///
/// The budget is the ceiling the check compares against, so a value the parser cannot read disables
/// the check by making it skip (a `None` from `parse_binary_size` is a comparison that does not
/// happen), and a value that reads HIGH disables it by making the comparison always pass.
#[test]
fn the_declared_budgets_round_trip_through_the_parser_and_never_read_high() {
    for ram in [
        1u64,
        1023,
        1024,
        33_464_061_952,
        32_680_724 * 1024,
        1_000_000_007,
        u64::MAX,
    ] {
        let h = super::HostInv {
            ncpu: 4,
            ram_bytes: Some(ram),
            root_total: Some(ram),
            ..blank_host()
        };
        let (text, _) = generated(&h);
        let cfg = crate::config::parse(&text).expect("parses");
        let cpu = cfg.cpu.first().expect("a [[cpu]] block is always written");
        let declared = cpu
            .memory
            .as_deref()
            .and_then(kern_common::parse_binary_size)
            .unwrap_or_else(|| panic!("ram {ram}: the declared memory is not a size: {text}"));
        assert!(
            declared <= ram,
            "ram {ram}: declared {declared} is ABOVE the measurement, which switches the check off"
        );
        assert!(
            ram - declared < 1024 * 1024,
            "ram {ram}: declared {declared} understates by more than a mebibyte"
        );
    }
}

/// NOTHING IS INVENTED WHERE NOTHING WAS MEASURED.
///
/// An absent budget is a state the validator handles by saying nothing. A defaulted one is a number
/// a reader acts on, and this project has already withdrawn two figures that were written because a
/// field looked empty.
#[test]
fn an_unmeasurable_host_gets_no_budget_rather_than_a_default() {
    let (text, rows) = generated(&super::HostInv {
        ncpu: 4,
        ..blank_host()
    });
    assert!(rows.is_empty(), "no budget can be overrun when none exists");
    let cfg = crate::config::parse(&text).expect("parses");
    assert_eq!(
        cfg.cpu.first().and_then(|c| c.memory.as_deref()),
        None,
        "an unreadable /proc/meminfo must leave the RAM budget undeclared, not guessed:\n{text}"
    );
    assert!(
        text.contains("# memory ="),
        "and it must say why the field is missing:\n{text}"
    );
    assert!(
        cfg.disk.is_empty(),
        "with no disk and no filesystem total there is nothing to declare:\n{text}"
    );
}

/// `toml_size` IS THE CONTRACT THE BUDGETS REST ON: readable back, and never above.
#[test]
fn toml_size_round_trips_and_only_ever_rounds_down() {
    const K: u64 = 1024;
    let mut cases: Vec<u64> = vec![
        1,
        2,
        1023,
        K,
        K + 1,
        K * K - 1,
        K * K,
        K * K + 1,
        K.pow(3),
        K.pow(4),
        K.pow(4) + 7,
        32_680_724 * K,
        959_203_416 * K,
        1_000_000_007,
        u64::MAX,
        u64::MAX - 1,
    ];
    // A deterministic spread, so the property is exercised on values nobody chose by hand. A fixed
    // multiplier and no RNG: a case that fails must fail again on the next run.
    let mut v: u64 = 3;
    for _ in 0..64 {
        cases.push(v);
        v = v.wrapping_mul(2_654_435_761).wrapping_add(12_345);
    }
    for n in cases {
        let Some(rendered) = super::toml_size(n) else {
            assert_eq!(n, 0, "only zero has no representation, got none for {n}");
            continue;
        };
        assert!(
            !rendered.contains('.'),
            "{n} rendered {rendered}, and the parser refuses a decimal"
        );
        let back = kern_common::parse_binary_size(&rendered)
            .unwrap_or_else(|| panic!("{n} rendered {rendered}, which the parser will not read"));
        assert!(
            back <= n,
            "{n} rendered {rendered} = {back}, which reads HIGH and disables the check"
        );
        assert!(
            n - back < K * K,
            "{n} rendered {rendered} = {back}, understating by a mebibyte or more"
        );
        // Exactness where it is promised: any multiple of a mebibyte, and anything under one.
        if n % (K * K) == 0 || n < K * K {
            assert_eq!(
                back, n,
                "{n} rendered {rendered} and lost bytes it need not"
            );
        }
    }
    assert_eq!(
        super::toml_size(0),
        None,
        "zero has no representation the parser takes back"
    );
}

/// `bounded` IS TOTAL: no input panics, including the inverted range `clamp` would abort on.
#[test]
fn bounded_is_total_and_prefers_the_ceiling_when_the_range_is_inverted() {
    assert_eq!(super::bounded(5, 1, 10), 5);
    assert_eq!(super::bounded(0, 1, 10), 1);
    assert_eq!(super::bounded(99, 1, 10), 10);
    assert_eq!(super::bounded(5, 5, 5), 5);
    // The range `u64::clamp` panics on. The ceiling wins, because every caller is sizing a budget
    // and the ceiling is the bound whose violation has a consequence.
    assert_eq!(super::bounded(5, 10, 1), 1);
    assert_eq!(super::bounded(u64::MAX, 0, u64::MAX), u64::MAX);
    assert_eq!(super::bounded(0, 0, 0), 0);
}

/// The four escapes the kernel writes into `mountinfo`, and the shapes that are not escapes.
#[test]
fn mountinfo_unescaping_handles_every_form_the_kernel_writes() {
    assert_eq!(super::unescape_mountinfo("/mnt/data"), "/mnt/data");
    assert_eq!(
        super::unescape_mountinfo("/mnt/my\\040disk"),
        "/mnt/my disk"
    );
    assert_eq!(super::unescape_mountinfo("/a\\011b"), "/a\tb");
    assert_eq!(super::unescape_mountinfo("/a\\012b"), "/a\nb");
    assert_eq!(super::unescape_mountinfo("/a\\134b"), "/a\\b");
    // A backslash that is not one of the four, and one with nothing after it: copied through, never
    // dropped and never a panic on a truncated escape at the end of the string.
    assert_eq!(super::unescape_mountinfo("/a\\999b"), "/a\\999b");
    assert_eq!(super::unescape_mountinfo("/a\\"), "/a\\");
    assert_eq!(super::unescape_mountinfo("\\"), "\\");
    // THE PANIC THIS FUNCTION USED TO CARRY. `\\04` followed by a multi-byte character puts the end
    // of the four-byte escape window in the middle of that character, and slicing a `String` there
    // panics. Verified by running it before the fix; the window is compared as bytes now.
    assert_eq!(super::unescape_mountinfo("/mnt/\\04è"), "/mnt/\\04è");
    assert_eq!(super::unescape_mountinfo("\\0è"), "\\0è");
    assert_eq!(super::unescape_mountinfo("\\è"), "\\è");
    // Multi-byte content must not be split by the byte-wise walk.
    assert_eq!(super::unescape_mountinfo("/mnt/caffè"), "/mnt/caffè");
    assert_eq!(
        super::unescape_mountinfo("/mnt/caffè\\040bar"),
        "/mnt/caffè bar"
    );
}

/// THE DISK NAMED BESIDE THE PATH IS THE DISK THAT HOLDS IT.
///
/// `/sys/block` sorted alphabetically gave `nvme0n1` on a host whose `/` is on `nvme1n1`. This
/// asserts against the kernel rather than against a fixture: whatever `disk_backing` answers must be
/// a real whole disk in `/sys/block`, and it must be the one `/proc/self/mountinfo` points at.
///
/// SKIPPED WITH A REASON on a host where `/` cannot be resolved (a container without a mountinfo
/// entry for it), because a skip that says why beats a green that measured nothing.
#[test]
fn the_disk_resolved_for_a_path_is_a_real_whole_disk() {
    let Some(dev) = super::disk_backing("/") else {
        eprintln!("SKIP: `/` did not resolve to a block device on this host");
        return;
    };
    assert!(
        std::path::Path::new(&format!("/sys/block/{dev}")).is_dir(),
        "{dev} is not a whole disk in /sys/block"
    );
    assert!(
        !std::path::Path::new(&format!("/sys/block/{dev}/partition")).exists(),
        "{dev} is a partition, so the climb to the whole disk did not happen"
    );
    // AND IT IS THE RIGHT DISK, checked against a source this code does not parse.
    //
    // "is a whole disk" alone would have stayed GREEN on the defect this replaced: `nvme0n1` is a
    // perfectly real whole disk, it just is not the one holding `/`.
    //
    // THE ORACLE IS A DEVICE NUMBER, NOT A NAME, and it used to be a name. `/proc/mounts` reports
    // whatever the mount was made with, and on a GitHub runner that is `/dev/root`: a legacy kernel
    // alias with no entry in `/sys/block` and no partition anywhere called `root`. The name
    // comparison could not see through it, so it turned a CORRECT answer, `sda`, into a failure on
    // every CI runner while passing on every developer machine. `stat("/").st_dev` is the number the
    // kernel itself used and cannot be aliased, while `/sys/block/<disk>/dev` and
    // `/sys/block/<disk>/<part>/dev` carry the same number from a tree the implementation never
    // reads, so a bug in its `mountinfo` parsing still cannot make the two agree.
    use std::os::unix::fs::MetadataExt as _;
    // Linux packs `dev_t` the way glibc's `makedev` does: major is 12 low bits plus 32 high bits,
    // minor is 8 low bits plus the rest. Written out rather than taken from libc so the oracle
    // shares no code with anything under test.
    let major = |d: u64| ((d >> 8) & 0xfff) | ((d >> 32) & !0xfff_u64);
    let minor = |d: u64| (d & 0xff) | ((d >> 12) & !0xff_u64);
    let devno = |p: String| -> Option<(u64, u64)> {
        let s = std::fs::read_to_string(p).ok()?;
        let (a, b) = s.trim().split_once(':')?;
        Some((a.trim().parse().ok()?, b.trim().parse().ok()?))
    };
    match std::fs::metadata("/").map(|m| m.dev()) {
        Ok(root) => {
            let want = (major(root), minor(root));
            // The disk itself carries the number when `/` is on an unpartitioned device; otherwise
            // one of its partitions does, which is the ordinary case.
            let mut holds = devno(format!("/sys/block/{dev}/dev")) == Some(want);
            if !holds {
                if let Ok(rd) = std::fs::read_dir(format!("/sys/block/{dev}")) {
                    holds = rd.filter_map(|e| e.ok()).any(|e| {
                        devno(format!(
                            "/sys/block/{dev}/{}/dev",
                            e.file_name().to_string_lossy()
                        )) == Some(want)
                    });
                }
            }
            assert!(
                holds,
                "`/` is device {}:{} and this resolved {dev}, which carries neither that number nor \
                 a partition holding it",
                want.0, want.1
            );
        }
        Err(e) => eprintln!("SKIP(partial): `/` could not be stat'd, so the oracle is silent: {e}"),
    }

    // A path that cannot exist resolves to whatever holds its longest existing prefix, and must
    // never resolve to something that is not a disk.
    let deep = super::disk_backing("/nonexistent-kern-test-path/deeper");
    if let Some(d) = deep {
        assert!(
            std::path::Path::new(&format!("/sys/block/{d}")).is_dir(),
            "a path under a nonexistent directory resolved to {d}, which is not a disk"
        );
    }
}

/// `fs_usage` AGREES WITH THE KERNEL, AND REFUSES RATHER THAN GUESSES.
#[test]
fn fs_usage_measures_a_real_filesystem_and_declines_an_impossible_path() {
    let (used, total) = super::fs_usage("/").expect("`/` is always measurable");
    assert!(total > 0, "a mounted filesystem has a nonzero total");
    assert!(used <= total, "used cannot exceed the total");
    assert_eq!(
        super::fs_usage("/definitely-not-a-path-on-this-host-kern"),
        None,
        "an unmeasurable path yields nothing, never a zero that would become a budget"
    );
    assert_eq!(
        super::fs_usage("has\0nul"),
        None,
        "a path with an interior NUL cannot name a file and must be refused, not truncated"
    );
}

/// A MOUNT CONTAINS A PATH, IT DOES NOT MERELY PREFIX ITS NAME.
///
/// `/variable` starts with `/var` and is not inside it. Picking the wrong mount picks the wrong
/// device number, and the device number is what a measured budget gets attributed to.
#[test]
fn a_mount_point_covers_only_what_is_really_under_it() {
    assert!(super::mount_covers("/", "/"));
    assert!(super::mount_covers("/home/alex", "/"));
    assert!(super::mount_covers("/var", "/var"));
    assert!(super::mount_covers("/var/log", "/var"));
    assert!(super::mount_covers("/var/log", "/var/"));
    // The case a string prefix gets wrong.
    assert!(!super::mount_covers("/variable", "/var"));
    assert!(!super::mount_covers("/variable/x", "/var"));
    assert!(!super::mount_covers("/vary", "/var"));
    // And the reverse: a mount deeper than the path does not contain it.
    assert!(!super::mount_covers("/var", "/var/log"));
    assert!(!super::mount_covers("", "/var"));
    // A relative path is not under any absolute mount but the comparison must not panic on it.
    assert!(!super::mount_covers("var/log", "/var"));
    // Mount points carrying a decoded space, which is what `unescape_mountinfo` hands over.
    assert!(super::mount_covers("/mnt/my disk/data", "/mnt/my disk"));
    assert!(!super::mount_covers("/mnt/my diskette", "/mnt/my disk"));
}

// ── the `ram` sentinel: the form kern accepts, now generated and now checked ──────────────────────

/// A `[[vdisk]] backend = "ram"` LARGER THAN THE HOST'S RAM MUST BE NAMED.
///
/// It was checked by nothing. There is no `[[disk]]` called `ram` and there cannot be (an id equal
/// to a reserved sentinel is refused), so the disk lookup found nothing and every RAM-backed volume
/// took the `continue`. Measured before this was written: `size = "500g"` against
/// `[[cpu]] memory = "31g"` validated clean.
///
/// The ceiling is RAM because a tmpfs is charged to the memory cgroup of the box that mounts it,
/// which is a measurement and not a reading: on this host, writing 512 MiB into the volume under
/// `--memory 256m` was killed with 137, and the identical write under `--memory 2g` completed.
#[test]
fn a_ram_backed_volume_is_measured_against_the_ram_the_file_declares() {
    let over = crate::config::parse(
        "[[cpu]]\nid = \"cpu:0\"\ncores = 2.0\nmemory = \"31g\"\n\
         [[vdisk]]\nname = \"huge\"\nbackend = \"ram\"\nsize = \"500g\"\n",
    )
    .expect("parses");
    let rows = crate::commands::over_declared_budget(&over);
    assert_eq!(
        rows.len(),
        1,
        "a 500G tmpfs on a 31G host must raise one row"
    );
    assert_eq!(rows[0].field, "size");
    assert!(
        rows[0].declared_by.contains("cpu:0"),
        "the row must attribute the ceiling to the block that declared it, got {:?}",
        rows[0].declared_by
    );
    assert!(
        !rows[0].declared_by.contains("backend 'ram'"),
        "`ram` declares nothing, so the row must not say it does: {:?}",
        rows[0].declared_by
    );

    // THE POSITIVE CONTROL: the same shape inside the budget raises nothing, so the case above is
    // not green against a check that fires on every RAM-backed volume.
    let within = crate::config::parse(
        "[[cpu]]\nid = \"cpu:0\"\ncores = 2.0\nmemory = \"31g\"\n\
         [[vdisk]]\nname = \"small\"\nbackend = \"ram\"\nsize = \"1g\"\n",
    )
    .expect("parses");
    assert!(
        crate::commands::over_declared_budget(&within).is_empty(),
        "a 1G tmpfs on a 31G host is not an overrun"
    );

    // Exactly at the ceiling is not over it.
    let exact = crate::config::parse(
        "[[cpu]]\nid = \"cpu:0\"\ncores = 2.0\nmemory = \"4g\"\n\
         [[vdisk]]\nname = \"exact\"\nbackend = \"ram\"\nsize = \"4g\"\n",
    )
    .expect("parses");
    assert!(
        crate::commands::over_declared_budget(&exact).is_empty(),
        "equal to the declared RAM is not over it"
    );
}

/// THE CEILING IS THE LARGEST `[[cpu]]`, because a volume is not bound to any one of them.
///
/// Profiles are paired at launch, so a volume that fits the biggest declared RAM might be filled;
/// only exceeding the biggest is a statement that holds however they are paired. Taking the first,
/// or the smallest, would warn about configurations that work.
#[test]
fn the_ram_ceiling_is_the_largest_cpu_block_not_the_first() {
    let cfg = crate::config::parse(
        "[[cpu]]\nid = \"small\"\ncores = 2.0\nmemory = \"2g\"\n\
         [[cpu]]\nid = \"large\"\ncores = 2.0\nmemory = \"64g\"\n\
         [[vdisk]]\nname = \"v\"\nbackend = \"ram\"\nsize = \"8g\"\n",
    )
    .expect("parses");
    assert!(
        crate::commands::over_declared_budget(&cfg).is_empty(),
        "8G fits the 64G block, so pairing it there works and nothing may be said"
    );
    // And past the largest, it is named against the largest.
    let cfg = crate::config::parse(
        "[[cpu]]\nid = \"small\"\ncores = 2.0\nmemory = \"2g\"\n\
         [[cpu]]\nid = \"large\"\ncores = 2.0\nmemory = \"64g\"\n\
         [[vdisk]]\nname = \"v\"\nbackend = \"ram\"\nsize = \"128g\"\n",
    )
    .expect("parses");
    let rows = crate::commands::over_declared_budget(&cfg);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].declared, "64G", "the ceiling is the largest block");
    assert!(rows[0].declared_by.contains("large"));
}

/// UNDECLARED IS SILENT, here as everywhere else in this table.
///
/// With no `[[cpu]] memory` in the file, kern does not know this machine's RAM and says nothing,
/// rather than reaching for the RAM of whatever host happens to be running `validate`. A check that
/// consulted the live machine would give two different answers for one file.
#[test]
fn a_ram_volume_is_silent_when_no_ram_budget_is_declared() {
    let cfg = crate::config::parse(
        "[[cpu]]\nid = \"cpu:0\"\ncores = 2.0\n\
         [[vdisk]]\nname = \"huge\"\nbackend = \"ram\"\nsize = \"9000g\"\n",
    )
    .expect("parses");
    assert!(
        crate::commands::over_declared_budget(&cfg).is_empty(),
        "with no declared RAM there is no ceiling to exceed"
    );
    // And with no `[[cpu]]` block at all.
    let cfg =
        crate::config::parse("[[vdisk]]\nname = \"huge\"\nbackend = \"ram\"\nsize = \"9000g\"\n")
            .expect("parses");
    assert!(crate::commands::over_declared_budget(&cfg).is_empty());
}

/// A TMPFS HAS NO DEVICE, so the two device throttles say nothing about it.
///
/// `iops` and `bandwidth` on a RAM-backed volume have no `[[disk]]` to be compared against, and
/// inventing a comparison against the host's RAM would be a number with no meaning. The absence is
/// asserted so a later edit that folds the `ram` branch into the disk branch is caught.
#[test]
fn a_ram_volume_has_no_device_throttles_to_check() {
    let cfg = crate::config::parse(
        "[[cpu]]\nid = \"cpu:0\"\ncores = 2.0\nmemory = \"31g\"\n\
         [[disk]]\nid = \"d0\"\npath = \"/tmp\"\nsize = \"50g\"\niops = 10\nbandwidth = \"1m\"\n\
         [[vdisk]]\nname = \"v\"\nbackend = \"ram\"\nsize = \"1g\"\niops = 99999\nbandwidth = \"99g\"\n",
    )
    .expect("parses");
    assert!(
        crate::commands::over_declared_budget(&cfg).is_empty(),
        "a tmpfs must not be measured against a [[disk]] it does not use"
    );
}

/// `config setup` MUST GENERATE THE `ram` FORM, because kern accepts it and generated nothing.
///
/// A form the tool takes but never writes is a form no reader of a generated file learns about. The
/// example is checked all the way through: it parses, it resolves as a tmpfs (no backing directory),
/// and it stays inside the RAM the same file declares.
#[test]
fn the_generated_config_shows_the_ram_backed_form_and_it_resolves() {
    const MIB: u64 = 1024 * 1024;
    let h = super::HostInv {
        ncpu: 8,
        ram_bytes: Some(8 * 1024 * MIB),
        root_total: Some(500 * 1024 * MIB),
        ..blank_host()
    };
    let (text, rows) = generated(&h);
    assert!(
        rows.is_empty(),
        "the example must not overrun: {rows:?}",
        rows = rows.len()
    );
    let cfg = crate::config::parse(&text).expect("parses");
    let ram_vol = cfg
        .vdisk
        .iter()
        .find(|v| v.backend == crate::config::BACKEND_RAM)
        .unwrap_or_else(|| panic!("no RAM-backed [[vdisk]] in the generated file:\n{text}"));
    // It resolves, and it resolves as a tmpfs: a backing directory would mean it landed on a disk.
    let resolved = crate::config::resolve_vdisk(&cfg, &ram_vol.name)
        .unwrap_or_else(|e| panic!("the generated RAM volume does not resolve: {e}\n{text}"));
    assert_eq!(
        resolved.backend_dir, None,
        "`backend = \"ram\"` must resolve to a tmpfs, not to a directory"
    );
    // And the size fits inside a small box's memory (512 MiB, the SDK sandboxes' default), or the
    // first reader who runs the example in one gets killed.
    let size = ram_vol
        .size
        .as_deref()
        .and_then(kern_common::parse_binary_size)
        .unwrap_or_else(|| panic!("the generated RAM volume has no readable size:\n{text}"));
    assert!(
        size <= 512 * MIB,
        "the example is {size} bytes and a 512 MiB box could not hold it"
    );
}

#[cfg(test)]
mod scratch_placement_tests {
    use crate::commands::rootfs::scratch_base_usable;
    use std::os::unix::fs::PermissionsExt;

    /// `$XDG_RUNTIME_DIR` is not always the operator's choice. A WSL distro with WSLg exports
    /// `/mnt/wslg/runtime-dir`, and a second uid that inherits it cannot write there: measured on
    /// WSL2, every `kern box` died with `overlay scratch: Permission denied (os error 13)`. The
    /// placement now asks first, and the question is asked about the deepest EXISTING ancestor,
    /// because the leaf is created on demand.
    #[test]
    fn a_scratch_path_is_probed_on_the_ancestor_that_exists() {
        let base = std::env::temp_dir().join(format!("kern-scratchprobe-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("temp dir");
        // The leaf does not exist yet, and that must not read as "unusable".
        assert!(
            scratch_base_usable(&base, &base.join("kern/scratch")),
            "a writable base with no leaf yet is usable"
        );
        if unsafe { libc::getuid() } == 0 {
            eprintln!("skip: the refusal arm needs a non-root uid (root bypasses W_OK)");
            let _ = std::fs::remove_dir_all(&base);
            return;
        }
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o555)).expect("chmod");
        assert!(
            !scratch_base_usable(&base, &base.join("kern/scratch")),
            "a base this user cannot write is not a place to put a box's writable layer"
        );
        // Positive control: the mode is what moved the answer, not the missing leaf.
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        assert!(scratch_base_usable(&base, &base.join("kern/scratch")));
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Writable is not enough: it must be OURS. `/tmp` is mode 1777 and owned by root, so it is the
    /// one directory every non-root uid can write and none of them owns - the exact shape of a
    /// `kern` dir another user created first under a shared `$XDG_RUNTIME_DIR`, and of a
    /// pre-created `/tmp/kern-<uid>` left by someone else.
    #[test]
    fn a_directory_owned_by_another_uid_is_refused_even_when_writable() {
        if unsafe { libc::getuid() } == 0 {
            eprintln!("skip: as root every directory is ours by permission (uid 0 owns /tmp here)");
            return;
        }
        let foreign = std::path::Path::new("/tmp");
        assert!(
            foreign.exists(),
            "the whole test rests on /tmp being present and root-owned"
        );
        assert!(
            !scratch_base_usable(
                std::path::Path::new("/nowhere-that-exists"),
                &foreign.join("kern-someone-else/scratch")
            ),
            "a root-owned ancestor is not a place to put this user's writable layer"
        );
        // Positive control: the OWNERSHIP is what refused it. Name the same directory as the system
        // base - the one component kern never created and therefore never requires to be ours - and
        // the same path is accepted.
        assert!(
            scratch_base_usable(foreign, &foreign.join("kern-someone-else/scratch")),
            "as the declared system base, /tmp is usable: so the refusal above was about ownership"
        );
    }
}

/// A MISSING BIND SOURCE IS PLANNED BEFORE IT IS CREATED, and the plan is the FULL path.
///
/// `kern` creates a missing bind source, as Docker does, and the registry guard has to answer before
/// anything exists on disk - otherwise a compose file could plant empty directories inside the
/// registry and have the mount refused afterwards, which leaves the refusal right and the
/// directories there.
///
/// THE FIRST VERSION ASKED ABOUT THE NEAREST EXISTING ANCESTOR AND THAT IS A DIFFERENT QUESTION. The
/// guard refuses any ANCESTOR of the registry root, because mounting one exposes the whole registry,
/// so the runtime directory itself answers "overlaps" and every path under it was treated as
/// registry-adjacent and never created. It was caught by a positive control, not by the first
/// measurement: a source outside the registry with the same parent was not created either.
#[test]
fn a_planned_bind_source_resolves_the_whole_path_and_not_just_its_ancestor() {
    use crate::commands::planned_bind_source;

    let base = std::env::temp_dir().join(format!("kern-planned-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).expect("base");
    let canon_base = std::fs::canonicalize(&base).expect("canonicalize base");

    // The whole tail is carried, however deep, and the part that exists is symlink-resolved.
    let deep = base.join("a/b/c");
    assert_eq!(
        planned_bind_source(deep.to_str().expect("utf8")),
        Some(canon_base.join("a/b/c")),
        "the plan must name where the directory would land, not where the walk stopped"
    );

    // An existing path plans as itself.
    assert_eq!(
        planned_bind_source(base.to_str().expect("utf8")),
        Some(canon_base.clone())
    );

    // A `..` inside the part that does not exist is not resolvable this way, and the answer is
    // None so that nothing is created. Conservative on purpose: the alternative is guessing where
    // the path lands and asking the guard about the wrong place.
    assert_eq!(
        planned_bind_source(base.join("x/../y").to_str().expect("utf8")),
        None
    );

    // THE CASE THE FIRST VERSION GOT WRONG. The plan for a path under the registry's PARENT must be
    // that path, which the guard allows; asking about the parent instead would have refused it.
    let planned = planned_bind_source(
        canon_base
            .join("not-the-registry/probe")
            .to_str()
            .expect("utf8"),
    )
    .expect("plannable");
    assert!(planned.ends_with("not-the-registry/probe"));
    assert!(planned.starts_with(&canon_base));

    let _ = std::fs::remove_dir_all(&base);
}

/// THE PRIVILEGED-PORT SENTENCE READS THE HOST'S RULE, and the read has to be asserted somewhere.
///
/// kern does not decide that 1024 is the boundary: it publishes by binding, and only classifies the
/// `EACCES` that comes back. This number exists so the message names the sysctl the kernel is
/// applying rather than a default it does not own, which also tells a machine owner which knob would
/// let port 80 through.
///
/// WHAT IS NOT MEASURED HERE, and it is the interesting half: that LOWERING the sysctl actually
/// makes kern publish port 80. That needs root on the host and could not be run on the machine this
/// was written on. The claim rests on the code path (the refusal is reached only from a failed bind)
/// and not on a measurement, and it is written that way in the commit.
#[test]
fn the_unprivileged_port_floor_is_read_from_the_host_and_falls_back_to_the_kernel_default() {
    use crate::commands::start::unprivileged_port_start_at;

    let dir = std::env::temp_dir().join(format!("kern-portfloor-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("case dir");

    let with = |name: &str, body: &str| {
        let f = dir.join(name);
        std::fs::write(&f, body).expect("write");
        unprivileged_port_start_at(f.to_str().expect("utf8"))
    };

    // A host that lowered it: the sentence must quote 80, not 1024.
    assert_eq!(with("lowered", "80\n"), 80);
    // A host that raised it.
    assert_eq!(with("raised", "2048\n"), 2048);
    // No trailing newline, which is how a hand-written file often looks.
    assert_eq!(with("bare", "443"), 443);
    // Unreadable, absent or nonsense: the kernel's own default, never 0 (which would make the
    // message claim every port is unprivileged) and never a panic.
    assert_eq!(with("junk", "not a number"), 1024);
    assert_eq!(with("empty", ""), 1024);
    assert_eq!(
        unprivileged_port_start_at(dir.join("does-not-exist").to_str().expect("utf8")),
        1024
    );
    // Out of range for a port: refused rather than truncated.
    assert_eq!(with("huge", "70000"), 1024);

    let _ = std::fs::remove_dir_all(&dir);
}

/// A MISSING BIND SOURCE INSIDE THE REGISTRY IS NOT CREATED, and the check runs BEFORE creation.
///
/// kern creates a missing bind source, as Docker does. The registry guard refuses to MOUNT a
/// trust-bearing directory, but it can only speak once the path exists, so creating first and asking
/// afterwards would leave the refusal correct and the directories planted: a compose file could make
/// `instances/<name>` appear and shadow a box's posture record.
///
/// THE POSITIVE CONTROL IS THE POINT. A source outside the registry with the SAME parent must be
/// created, or this test would pass against a kern that stopped creating anything at all - which is
/// exactly the state the first version of the guard produced, and it took a control to see it.
#[test]
fn a_bind_source_inside_the_registry_is_never_created_and_one_beside_it_is() {
    let _g = crate::env_guard();
    use crate::commands::parse_volumes;

    // The registry ROOT is the parent of `instances/`; `registry_root` itself is private, and the
    // public `dir()` is the same path one level down, which is what the guard is written against.
    let Some(root) = crate::registry::dir()
        .ok()
        .as_deref()
        .and_then(std::path::Path::parent)
        .and_then(|r| std::fs::canonicalize(r).ok())
    else {
        eprintln!("skipping: no registry root on this host");
        return;
    };
    let inside = root.join("instances").join("kern-guard-probe");
    let beside = root
        .parent()
        .expect("the registry root has a parent")
        .join("kern-not-the-registry-probe");
    let _ = std::fs::remove_dir_all(&inside);
    let _ = std::fs::remove_dir_all(&beside);

    let spec = format!("{}:/mnt/x", inside.to_str().expect("utf8"));
    assert!(
        parse_volumes(&[spec]).is_err(),
        "a mount inside the registry must be refused"
    );
    assert!(
        !inside.exists(),
        "and nothing may be created there on the way to refusing it"
    );

    // THE CONTROL: same parent, outside the registry, must be created and accepted.
    let ok_spec = format!("{}:/mnt/x", beside.to_str().expect("utf8"));
    assert!(
        parse_volumes(&[ok_spec]).is_ok(),
        "a missing source outside the registry is created, as Docker does"
    );
    assert!(
        beside.exists(),
        "if this is absent the refusal above proves nothing: kern would simply create nothing"
    );
    let _ = std::fs::remove_dir_all(&beside);
}

/// A PORT KERN CANNOT BIND IS MOVED, AND THE MOVE IS PREDICTABLE.
///
/// Rootless, the kernel refuses a bind below `net.ipv4.ip_unprivileged_port_start`, and 15 of the 39
/// samples Docker itself ships publish such a port (`80` in fourteen of them). Refusing means more
/// than a third of Docker's own examples do not start here for a reason about the machine rather
/// than the file. `+ 8000` is one rule that lands on the conventional alternative for every port
/// people actually publish.
#[test]
fn a_privileged_port_moves_to_the_conventional_alternative_and_never_onto_a_taken_one() {
    use crate::commands::shift_privileged_ports;
    let map = |host: u16, box_port: u16, udp: bool| kern_isolation::PortMap {
        bind: std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
        implicit: false,
        host,
        box_port,
        udp,
        host_pool: None,
    };

    let mut ports = vec![map(80, 80, false), map(443, 443, false)];
    let moved = shift_privileged_ports(&mut ports, 1024);
    assert_eq!(moved, vec![(80, 8080), (443, 8443)]);
    assert_eq!(ports[0].host, 8080);
    assert_eq!(ports[1].host, 8443);
    // The BOX side is untouched: the service still listens where its config says it does.
    assert_eq!(ports[0].box_port, 80);

    // THE SAME PORT ON TWO PROTOCOLS MOVES TOGETHER. Docker's DNS sample publishes 53/tcp and
    // 53/udp; landing them on two different host ports would be a defect that is very hard to see.
    let mut dns = vec![map(53, 53, false), map(53, 53, true)];
    assert_eq!(shift_privileged_ports(&mut dns, 1024), vec![(53, 8053)]);
    assert_eq!(dns[0].host, 8053);
    assert_eq!(dns[1].host, 8053);

    // A SHIFT NEVER LANDS ON A PORT THIS BOX ALREADY CLAIMS, or the second bind would fail with
    // `EADDRINUSE` blamed on some other process.
    let mut clash = vec![map(80, 80, false), map(8080, 8080, false)];
    assert_eq!(shift_privileged_ports(&mut clash, 1024), vec![(80, 8081)]);
    assert_eq!(clash[0].host, 8081);
    assert_eq!(clash[1].host, 8080);

    // NOTHING MOVES WHEN NOTHING NEEDS TO. On a host whose owner lowered the sysctl, port 80 is
    // bindable and kern must leave it exactly where the file put it.
    let mut low_floor = vec![map(80, 80, false)];
    assert!(shift_privileged_ports(&mut low_floor, 80).is_empty());
    assert_eq!(low_floor[0].host, 80);

    // And an ordinary port is never touched, whatever the floor.
    let mut ordinary = vec![map(8080, 80, false)];
    assert!(shift_privileged_ports(&mut ordinary, 1024).is_empty());
    assert_eq!(ordinary[0].host, 8080);
}

/// `privileged: true` IS THE OPERATOR'S TO GRANT, NEVER THE FILE'S TO TAKE.
///
/// The key relaxes the seccomp filter, and the rule this codebase does not bend is that a policy a
/// downloaded file can defeat is not a policy: the same reason `vgpio` device grants need
/// `--allow-device-grants`. Without a grant the field is CLEARED, so no site downstream can emit
/// the flag by accident, and the sentence names both ways to grant it.
///
/// WHAT THE GRANT IS AND IS NOT, measured end to end on a running box: `CapEff` goes from
/// `00000110bd84efff` to `000001ffffffffff` and `Seccomp` stays `2` in both, because kern never runs
/// a box without a filter. What stays closed: writing `/proc/sys/kernel/core_pattern` is
/// `Permission denied`, and a box that mounts `cgroup2` for itself sees its own `memory.max` of
/// 268435456 and gets `EPERM` trying to raise it.
#[test]
fn a_file_cannot_grant_itself_privileged_and_the_grant_clears_the_field() {
    use crate::commands::apply_privileged_grant;

    let mk = || {
        crate::compose::parse(
            "services:\n  a:\n    image: alpine\n    privileged: true\n  \
             b:\n    image: alpine\n",
        )
        .expect("parses")
    };

    // NOT GRANTED: the field is cleared and the reader is told how to grant it.
    let mut boxes = mk();
    let note =
        apply_privileged_grant(&mut boxes, false).expect("a service asked, so it is owed one");
    assert!(
        !boxes[0].privileged,
        "the field must be cleared, not merely unused"
    );
    assert!(note.contains("--allow-privileged"), "{note}");
    assert!(
        note.contains("compose_privileged"),
        "and the config spelling too: {note}"
    );
    assert!(note.contains("run unprivileged"), "{note}");

    // GRANTED: the field survives and the sentence says what is NOT given, which is the half that
    // makes the grant honest.
    let mut boxes = mk();
    let note = apply_privileged_grant(&mut boxes, true).expect("owed");
    assert!(boxes[0].privileged);
    assert!(
        note.contains("/proc/sys") && note.contains("devices"),
        "what a rootless grant cannot give must be named: {note}"
    );

    // THE CONTROL: a service that never asked is untouched either way, and a stack where nobody
    // asked is owed no sentence at all.
    assert!(!boxes[1].privileged);
    let mut none = crate::compose::parse("services:\n  a:\n    image: alpine\n").expect("parses");
    assert_eq!(apply_privileged_grant(&mut none, false), None);
    assert_eq!(apply_privileged_grant(&mut none, true), None);
}

/// A SECRET FROM THE ENVIRONMENT NEVER TOUCHES `argv`, and that is the whole reason the flag takes
/// a NAME instead of a value.
///
/// `/proc/<pid>/cmdline` is world-readable on Linux, and when kern re-execs under a systemd scope
/// the argv is recorded in the journal, where it outlives the box. kern's own `--secret NAME=value`
/// warns about exactly this and steers to stdin or a file; a compose file's
/// `secrets:` with an `environment:` source has neither, so it needs a third way in.
///
/// MEASURED with a positive control, which is what makes the negative mean anything: with
/// `--secret pw=<value>` the scan found the value in 3 of 3 box processes' `argv`; with
/// `--secret-env pw` it found it in 0 of 3, and `/run/secrets/pw` still held the value.
#[test]
fn a_secret_from_the_environment_is_read_from_the_environment_and_refused_when_absent() {
    let _g = crate::env_guard();
    use crate::secret::{parse_secret_envs, secret_env_var};

    // The variable name is DERIVED, so the driver and the box cannot look in two different places.
    assert_eq!(secret_env_var("db_password"), "KERN_SECRET_db_password");
    // THE PREFIX THE HOLDER SCRUBS BY MUST BE THE ONE SECRETS ARE NAMED WITH. `pod create` strips
    // every `KERN_SECRET_*` from the holder's environment before forking it, because the holder has
    // no use for a secret and the longest life of anything in a stack. A scrub keyed on a DIFFERENT
    // string than the naming would be worse than no scrub at all: it would look done.
    assert!(
        secret_env_var("x").starts_with(crate::secret::ENV_PREFIX),
        "the naming and the prefix the holder scrubs by have drifted apart"
    );

    // Absent variable: an ERROR, not an empty secret. A service reading a password file would take
    // the empty string as the password and fail somewhere else entirely.
    let missing = parse_secret_envs(&["kern_test_absent_secret".to_string()], 0o444);
    match missing {
        Err(crate::error::Error::Sandbox(msg)) => {
            assert!(msg.contains("KERN_SECRET_kern_test_absent_secret"), "{msg}");
            assert!(
                msg.contains("/run/secrets/"),
                "and where it would have landed: {msg}"
            );
        }
        other => panic!("an unset variable must be refused: {other:?}"),
    }

    // Present: the bytes are the variable's value, and the mode travels with it.
    // SAFETY: single-threaded test process setting a variable it alone reads.
    crate::set_global_env("KERN_SECRET_kern_test_present", "hunter2");
    let got = parse_secret_envs(&["kern_test_present".to_string()], 0o444).expect("present");
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].name, "kern_test_present");
    assert_eq!(got[0].bytes, b"hunter2".to_vec());
    assert_eq!(got[0].mode, 0o444);

    // A duplicate name would deliver two different contents to one path.
    let dup = parse_secret_envs(
        &[
            "kern_test_present".to_string(),
            "kern_test_present".to_string(),
        ],
        0o444,
    );
    assert!(
        dup.is_err(),
        "two sources for one /run/secrets path must be refused"
    );

    // A name that cannot be a path component is refused before anything is read.
    assert!(parse_secret_envs(&["../escape".to_string()], 0o444).is_err());
    // SAFETY: as above.
    crate::unset_global_env("KERN_SECRET_kern_test_present");
}

/// `--env-file` READS THE `.env` FORMAT DOCKER READS, because it is the same format and now the same
/// reader.
///
/// This function used to be a second implementation: split on the first `=`, keep the rest verbatim.
/// It therefore kept quotes, kept a trailing ` # comment`, did not know `export `, and did not know
/// the `K:V` spelling - while `kern_compose::parse_dotenv`, ten files away, implemented all four.
///
/// MEASURED on Zabbix's `env_vars/.env_srv`, which ends a line with ` # Available since 6.0.0`: the
/// comment arrived inside the value and `zabbix_server` exited with `invalid "NodeAddress"
/// configuration parameter: address "zabbix-server:10051 # Available since 6.0.0" is invalid`. A
/// config error naming a value nobody wrote that way is the shape a parsing difference takes when it
/// reaches a workload.
#[test]
fn an_env_file_is_read_with_dockers_rules_not_a_second_parser() {
    let _g = crate::env_guard();
    let dir = std::env::temp_dir().join(format!("kern-envfile-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join("env");
    std::fs::write(
        &path,
        concat!(
            "# un commento\n",
            "\n",
            "ZBX_NODEADDRESS=zabbix-server:10051 # Available since 6.0.0\n",
            "export EXPORTED=1\n",
            "QUOTED=\"con spazi\"\n",
            "LITERAL='$NON_ESPANSO'\n",
            "COLON: due-punti\n",
            "HASHINSIDE=colore#ff0000\n",
        ),
    )
    .expect("write env file");

    let pairs = super::parse_env_files(&[path.to_string_lossy().into_owned()]).expect("parses");
    let get = |k: &str| {
        pairs
            .iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.as_str())
            .unwrap_or("<assente>")
    };
    // THE CASE THAT BROKE ZABBIX: an inline comment preceded by a space ends the value.
    assert_eq!(get("ZBX_NODEADDRESS"), "zabbix-server:10051");
    assert_eq!(get("EXPORTED"), "1");
    assert_eq!(get("QUOTED"), "con spazi");
    // Single quotes keep a `$` literal - the escape hatch, and proof the value is not interpolated
    // out of existence.
    assert_eq!(get("LITERAL"), "$NON_ESPANSO");
    assert_eq!(get("COLON"), "due-punti");
    // A `#` with no space before it is part of the value, not a comment: a colour, a fragment URL.
    assert_eq!(get("HASHINSIDE"), "colore#ff0000");

    // A LINE THAT BINDS NOTHING IS STILL AN ERROR. The shared reader is deliberately total (one
    // stray line must not take a whole stack down), so this file's own strictness is checked here,
    // by name, rather than inherited.
    let bad = dir.join("bad");
    std::fs::write(&bad, "K=1\nquesta riga non lega niente\n").expect("write");
    let err = super::parse_env_files(&[bad.to_string_lossy().into_owned()])
        .expect_err("a line with no delimiter is refused");
    assert!(format!("{err}").contains("bad line 2"), "{err}");

    let _ = std::fs::remove_dir_all(&dir);
}

/// `--env-file` READS AS THE DOCKER CLI READS (Docker 29.1.3, measured value by value): quotes,
/// ` #` and trailing spaces stay in the value, leading whitespace and a BOM go, a bare name with no
/// value in kern's environment is dropped, and a name with a space or no name is refused with
/// Docker's sentence. The `.env` reader beside it still strips the quotes, the control that the
/// two flags now read the same line differently.
#[test]
fn the_cli_env_file_keeps_values_as_written() {
    let _g = crate::env_guard();
    let dir = std::env::temp_dir().join(format!("kern-cli-envfile-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join("env");
    std::fs::write(
        &path,
        "\u{feff}Q=\"quote\"\nS='single'\n  H=x # comment\nT=trail  \n# c\n\nI= lead\nKERN_TEST_SURELY_UNSET_9\n",
    )
    .expect("write");
    let file = [path.to_string_lossy().into_owned()];
    let pairs = super::parse_cli_env_files(&file).expect("parses");
    let want: Vec<(String, String)> = [
        ("Q", "\"quote\""),
        ("S", "'single'"),
        ("H", "x # comment"),
        ("T", "trail  "),
        ("I", " lead"),
    ]
    .iter()
    .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
    .collect();
    assert_eq!(pairs, want);
    std::fs::write(&path, "Q=\"quote\"\n").expect("write");
    let dotenv = super::parse_env_files(&file).expect("parses");
    assert!(
        dotenv.contains(&("Q".to_string(), "quote".to_string())),
        "{dotenv:?}"
    );
    for (body, said) in [
        ("export X=1\n", "variable 'export X' contains whitespaces"),
        ("SP = x\n", "variable 'SP ' contains whitespaces"),
        ("=x\n", "no variable name on line '=x'"),
    ] {
        std::fs::write(&path, body).expect("write");
        let err = super::parse_cli_env_files(&file)
            .expect_err("refused")
            .to_string();
        assert!(err.contains(said), "{body:?}: {err}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The opaque probe DECLINES TO FORK when this process has more than one thread.
///
/// After `fork()` in a threaded process only async-signal-safe calls are legal: an allocation whose
/// lock another thread happened to hold at the instant of the fork deadlocks the child forever, and
/// the parent then waits on a child that will never exit - a `kern build` that hangs with no output.
/// The probe's child allocates (it joins paths and walks a directory), so it must not run there.
///
/// `merged_view_extract` and `with_id_mapped_userns` both enforce this already; the probe did not,
/// and the invariant held only because `kern build` happens to be single-threaded where it runs
/// (verified with `strace`: no `CLONE_THREAD` in the build process, with a cached base and a live
/// pull). "Happens to" is not a guarantee, and a later thread anywhere in the build path would have
/// turned it into a hang rather than an error.
///
/// The thread is parked on a channel rather than sleeping: a timing-based test would decide whether
/// the guard is under test by how fast the machine is.
#[test]
fn the_opaque_probe_refuses_to_fork_from_a_threaded_process() {
    use crate::commands::OpaqueProbe;
    // The probe builds its tree under `$XDG_CACHE_HOME`, which is process-global: without the lock
    // this races every other test in this binary, and `main.rs` refuses to let it.
    let _g = crate::env_guard();

    // WHERE THE POSITIVE CONTROL LIVES, since it cannot live here: libtest runs every test on a
    // spawned thread, so this process is NEVER single-threaded and the "the probe does run when it
    // is alone" direction is unreachable from inside the harness. It is covered where it is real -
    // a `kern build` that comes out LAYERED has had this probe return `Honoured`, because the
    // layered path is the one `Inconclusive` and `NotHonoured` both refuse. The integration test
    // `a_cache_path_with_special_characters_still_pulls_builds_and_stacks_layers` asserts exactly
    // that, by reading the `.layers` manifest a flat build never writes.
    //
    // So this test asserts the DIRECTION the harness can reach, and starts by proving its premise
    // rather than assuming it.
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let helper = std::thread::spawn(move || {
        let _ = done_tx.send(()); // "I am alive"
        let _ = rx.recv(); // park until the assertion below has run
    });
    done_rx.recv().expect("the helper thread must start");
    // THE PREMISE, CHECKED: if `/proc/self/status` did not see the extra thread, the assertion below
    // would be testing nothing and would pass on a removed guard.
    assert!(
        !kern_isolation::single_threaded(),
        "the helper thread did not register in /proc/self/status, so this test cannot see threads"
    );

    let verdict = crate::commands::probe_opaque_honored();
    let _ = tx.send(());
    helper.join().expect("helper thread");

    assert!(
        matches!(verdict, OpaqueProbe::Inconclusive(23)),
        "the probe forked from a threaded process, where its child's first allocation can deadlock"
    );
}

/// `--mount` carries a source path that `-v` cannot express, and says so when `-v` is asked to.
///
/// THE TWO FORMS ARE NOT INTERCHANGEABLE AND THE CODE PRETENDED THEY WERE. `parse_mount_spec` read
/// `src=`, `dst=` and `ro` out of a `key=value` list and then built a `src:dst:ro` STRING for the
/// `-v` parser to split again, so a source containing a `:` was destroyed by the very form that
/// exists to carry it: `--mount type=bind,src=/tmp/a:b,dst=/data` came back as
/// `bad -v '/tmp/a:b:/data'`. Same shape as the overlay layer chain - fields joined into one string
/// and cut apart by the next reader.
///
/// The `-v` GRAMMAR IS UNCHANGED, because it is Docker's and a source with a `:` is inexpressible
/// there on the reference too. What changed is the refusal: it named `/data`, the TARGET the caller
/// had asked for, as an unknown mount option.
#[test]
fn a_mount_carries_a_source_a_dash_v_cannot_express_and_the_refusal_says_which() {
    use crate::commands::split_volume_spec;

    // `-v` still splits exactly as before for everything it can express.
    assert_eq!(
        split_volume_spec("/srv/app:/app").expect("two fields"),
        ("/srv/app".to_string(), "/app".to_string(), false)
    );
    assert_eq!(
        split_volume_spec("/srv/app:/app:ro").expect("three fields"),
        ("/srv/app".to_string(), "/app".to_string(), true)
    );
    assert_eq!(
        split_volume_spec("data:/data:rw,z").expect("an option LIST is one field"),
        ("data".to_string(), "/data".to_string(), false)
    );

    // A `:` in the source: refused, and the message names the cause and the way out. The old text
    // called the target an unknown option, which sent the reader to check their spelling of `ro`.
    let said = match split_volume_spec("/tmp/a:b:/data") {
        Err(e) => format!("{e}"),
        Ok(v) => panic!("a source with a ':' must not parse as `-v`, got {v:?}"),
    };
    assert!(
        said.contains("--mount") && said.contains("source"),
        "the refusal must name the cause and the form that carries it: {said}"
    );
    assert!(
        !said.contains("unknown mount option"),
        "still blaming the target for being an option: {said}"
    );
    // A genuinely misspelled option is still reported as one.
    let opt = match split_volume_spec("/tmp:/data:rn") {
        Err(e) => format!("{e}"),
        Ok(v) => panic!("an unknown option must not parse, got {v:?}"),
    };
    assert!(
        opt.contains("unknown mount option"),
        "a real typo must still read as a typo: {opt}"
    );
}

#[cfg(test)]
mod layer_sweep_tests {
    use crate::commands::*;

    /// A cache holding ONE orphaned build layer: `L/<key>/` with a payload file, its `<key>.ok`
    /// sentinel, and no `.layers` manifest naming it. The key is a valid `<32hex>`, which is the only
    /// shape the sweep will touch.
    fn orphaned_layer(tag: &str, payload: usize) -> (std::path::PathBuf, String) {
        let cache = std::env::temp_dir().join(format!("kern-sweep-{tag}-{}", std::process::id()));
        let _ = remove_tree_forced(&cache);
        let key = String::from("0123456789abcdef0123456789abcdef");
        let dir = cache.join("L").join(&key);
        std::fs::create_dir_all(&dir).expect("mkdir layer");
        std::fs::write(dir.join("payload"), vec![0u8; payload]).expect("write payload");
        std::fs::write(cache.join("L").join(format!("{key}.ok")), b"").expect("write sentinel");
        (cache, key)
    }

    /// THE DEFECT, in the state an outside report measured it in against v0.32.0.
    ///
    /// A build layer can hold a directory with no owner write bit: `dr-xr-xr-x` is ordinary in
    /// Fedora-based images, and a layer built around a non-root user leaves worse. Unlinking a child
    /// needs write ON ITS PARENT, so `std::fs::remove_dir_all` stops at the first such directory,
    /// removes everything it reached on the way, and returns an error. The sweep's old shape was
    /// `if remove_dir_all(..).is_ok() { count += 1 }` with no other arm, so that layer was left on
    /// disk, uncounted and unnamed, while its `<key>.ok` sentinel could survive the same pass - and
    /// `layer_cached` reads sentinel-plus-directory as a HIT. The next build then treated a
    /// half-emptied layer as complete: measured from outside, a layer from `RUN useradd -m -u 10001
    /// app` kept `home/app` and `sys/` while `etc/passwd` was gone, `compose build` printed `built`,
    /// and the box died with "user 'app' has no account in the image's /etc/passwd".
    ///
    /// The control is armed deliberately and it doubles as the fixture: the failed `remove_dir_all`
    /// IS the partial removal, so the sweep below runs against the exact state that was reported.
    #[test]
    fn the_sweep_reclaims_a_layer_a_plain_remove_dir_all_cannot() {
        use std::os::unix::fs::PermissionsExt;
        let (cache, key) = orphaned_layer("ro", 4096);
        let lc = cache.join("L");
        let dir = lc.join(&key);
        let ro = dir.join("proc");
        std::fs::create_dir_all(&ro).expect("mkdir ro");
        std::fs::write(ro.join("kmsg"), b"x").expect("write kmsg");
        std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o555)).expect("chmod ro");

        if crate::commands::tests::permission_bits_block_unlink() {
            assert!(
                std::fs::remove_dir_all(&dir).is_err(),
                "remove_dir_all unexpectedly succeeded - the fixture no longer reproduces the bug"
            );
            assert!(
                dir.is_dir(),
                "the partial layer must still be a directory - that is what makes the hit false"
            );
            assert!(
                layer_cached(&lc, &key),
                "and before the sweep it still reads as a cache HIT, which is the defect itself"
            );
        } else {
            // Said out loud rather than skipped silently: as root `CAP_DAC_OVERRIDE` walks straight
            // through a 0o555 directory, so the control cannot be armed. The sweep is still asserted.
            eprintln!(
                "SKIP(partial): running as root, so a 0o555 directory does not block the unlink and \
                 the positive control cannot be armed; the sweep below is still asserted"
            );
        }

        let swept = sweep_orphan_layers_charged(&cache, None);
        assert_eq!(swept.removed, 1, "the orphaned layer must be reclaimed");
        assert!(
            swept.freed > 0,
            "and its bytes charged, got {}",
            swept.freed
        );
        assert_eq!(
            swept.stuck.len(),
            0,
            "nothing should be stuck on a tree this user owns"
        );
        assert!(!dir.exists(), "the layer directory must be gone");
        assert!(
            !lc.join(format!("{key}.ok")).exists(),
            "its sentinel must be gone with it"
        );
        assert!(
            !layer_cached(&lc, &key),
            "and the key must no longer read as a cache hit"
        );
        let _ = remove_tree_forced(&cache);
    }

    /// THE SENTINEL GOES FIRST, so a key the sweep considered is never hittable afterwards - whatever
    /// happened to its directory. Here the directory is already absent, which is the one shape an
    /// unprivileged test can construct: the lone `<key>.ok` must go, and it must be counted as
    /// nothing, because no bytes were reclaimed.
    #[test]
    fn a_sentinel_with_no_layer_is_removed_and_charged_nothing() {
        let (cache, key) = orphaned_layer("lone", 0);
        let lc = cache.join("L");
        std::fs::remove_dir_all(lc.join(&key)).expect("drop the layer dir");
        assert!(
            lc.join(format!("{key}.ok")).exists(),
            "fixture: the sentinel outlives the directory"
        );

        let swept = sweep_orphan_layers_charged(&cache, None);
        assert_eq!(swept.removed, 0, "there was no directory to remove");
        assert_eq!(swept.freed, 0, "so nothing can have been freed");
        assert!(swept.stuck.is_empty(), "and nothing is stuck");
        assert!(
            !lc.join(format!("{key}.ok")).exists(),
            "the orphaned sentinel must still be taken"
        );
        let _ = remove_tree_forced(&cache);
    }

    /// THE BLAST RADIUS, pinned. The loop was restructured to read every key before deleting any of
    /// them, and a reference set that is consulted one entry later than it used to be is exactly the
    /// kind of change that quietly widens what a sweep takes. A layer named by a `.layers` manifest
    /// is live, shared, and must survive untouched - sentinel included.
    #[test]
    fn a_referenced_layer_is_left_alone() {
        let (cache, key) = orphaned_layer("ref", 2048);
        let lc = cache.join("L");
        // The manifest's first line is the base ref; every line after it is a layer key.
        std::fs::write(
            cache.join("app_latest-abc.layers"),
            format!("alpine:3.19\n{key}\n"),
        )
        .expect("write manifest");

        let swept = sweep_orphan_layers_charged(&cache, None);
        assert_eq!(swept.removed, 0, "a referenced layer is not an orphan");
        assert_eq!(swept.freed, 0, "and nothing of it may be charged");
        assert!(
            swept.stuck.is_empty(),
            "nothing was attempted, so nothing stuck"
        );
        assert!(lc.join(&key).is_dir(), "the layer must still be there");
        assert!(
            layer_cached(&lc, &key),
            "and it must still read as a cache hit"
        );
        let _ = remove_tree_forced(&cache);
    }

    /// A PLANTED `...ok` MUST NOT STEER THE SWEEP, and this repository has already paid for that
    /// exact shape once: a file literally named `...ok` has `Path::file_stem() == ".."`, which an
    /// unchecked `join` turns into the cache's PARENT. The guard here is the key test itself -
    /// `strip_suffix(".ok")` leaves `..`, which is two characters and not thirty-two hex - and a
    /// guard nobody exercises is a guard nobody can trust.
    #[test]
    fn a_planted_dotdot_sentinel_steers_nothing() {
        let (cache, key) = orphaned_layer("dotdot", 64);
        let lc = cache.join("L");
        // A sibling of the cache that the `..` stem would reach if the key check ever went away.
        let bystander = cache
            .join("..")
            .join(format!("kern-sweep-bystander-{}", std::process::id()));
        std::fs::create_dir_all(&bystander).expect("mkdir bystander");
        std::fs::write(bystander.join("keep"), b"x").expect("write bystander");
        std::fs::write(lc.join("...ok"), b"evil:latest").expect("plant");

        let swept = sweep_orphan_layers_charged(&cache, None);
        assert_eq!(swept.removed, 1, "only the real orphan is reclaimed");
        assert!(
            lc.join("...ok").exists(),
            "the planted sentinel is not a `<32hex>` key, so the sweep must leave it alone"
        );
        assert!(
            bystander.join("keep").exists(),
            "and nothing outside the layer store may be touched"
        );
        assert!(!lc.join(&key).exists(), "the genuine orphan still goes");
        let _ = remove_tree_forced(&bystander);
        let _ = remove_tree_forced(&cache);
    }

    /// A SYMLINK AT `L/<key>` IS UNLINKED, NEVER FOLLOWED. `is_dir()` follows links, so a link to a
    /// directory outside the cache passes the sweep's own test for "this is a layer"; what stops it
    /// from becoming a recursive delete of someone's home directory is that the remover underneath
    /// stats with `symlink_metadata` and unlinks a non-directory instead of descending it. That is a
    /// property of `remove_tree_forced` rather than of this loop, which is exactly why it is pinned
    /// from here: this is the caller that can hand it such a path.
    #[test]
    fn a_symlinked_layer_loses_only_the_link() {
        let (cache, key) = orphaned_layer("symlink", 32);
        let lc = cache.join("L");
        std::fs::remove_dir_all(lc.join(&key)).expect("drop the real layer");
        let outside = cache
            .join("..")
            .join(format!("kern-sweep-outside-{}", std::process::id()));
        std::fs::create_dir_all(&outside).expect("mkdir outside");
        std::fs::write(outside.join("precious"), b"x").expect("write precious");
        std::os::unix::fs::symlink(&outside, lc.join(&key)).expect("plant the symlink");
        assert!(
            lc.join(&key).is_dir(),
            "fixture: the link reads as a directory, which is what makes it dangerous"
        );

        let _ = sweep_orphan_layers_charged(&cache, None);
        assert!(
            outside.join("precious").exists(),
            "the target of the link must be untouched"
        );
        assert!(
            std::fs::symlink_metadata(lc.join(&key)).is_err(),
            "and the link itself must be gone"
        );
        let _ = remove_tree_forced(&outside);
        let _ = remove_tree_forced(&cache);
    }

    /// The sentence a stuck sweep prints, pinned where it is BUILT rather than where it is printed.
    /// The real cause of a stuck layer is a subuid-owned file, which an unprivileged test cannot
    /// create, so the filesystem half of that path is not reproducible here - the wording is, and it
    /// is the half a reader depends on: a note that omits the key leaves them grepping a cache for
    /// the one directory that blocked it.
    #[test]
    fn the_stuck_note_names_the_count_the_bytes_the_key_and_the_reason() {
        let quiet = LayerSweep {
            removed: 3,
            freed: 4096,
            stuck: Vec::new(),
        };
        assert!(
            quiet.stuck_note("build layer").is_none(),
            "an ordinary sweep says nothing extra"
        );

        let swept = LayerSweep {
            removed: 1,
            freed: 1024,
            stuck: vec![
                StuckLayer {
                    key: String::from("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                    bytes: 2 * 1024 * 1024,
                    why: std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "Permission denied at /c/L/aaaa/home/app is owned by uid 100999, not you",
                    ),
                },
                StuckLayer {
                    key: String::from("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
                    bytes: 1024 * 1024,
                    why: std::io::Error::other("whatever"),
                },
            ],
        };
        assert_eq!(swept.stuck_bytes(), 3 * 1024 * 1024, "both are counted");
        let note = swept
            .stuck_note("build layer")
            .expect("a sweep with stuck layers has something to say");
        assert!(
            note.contains("2 orphaned build layers could not be removed"),
            "the count and the plural: {note}"
        );
        // `human_bytes` renders exactly 3 MiB as `3M`, with no decimal: asserted against what it
        // actually prints, not against what the shape of the number suggested.
        assert!(note.contains("3M still on disk"), "the bytes: {note}");
        assert!(
            note.contains("L/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            "the key, as a path the reader can look at: {note}"
        );
        assert!(
            note.contains("uid 100999"),
            "and the reason, unabridged: {note}"
        );
    }
}

#[cfg(test)]
mod exec_scope_decision_tests {
    use crate::commands::*;

    /// THE BRANCH NO DEVELOPER MACHINE EXERCISES, which is why it is a pure function and why this
    /// test exists at all.
    ///
    /// `kern exec` refused outright on every host that runs kern outside the cgroup tree it
    /// delegates: a shell in `/init.scope`, which is how WSL starts every terminal, and an ordinary
    /// `ssh` session on Ubuntu 24.04, Fedora 44, Debian 13 and Rocky 10.2. A desktop session is
    /// INSIDE that tree, so the interesting half of this decision is the half that never runs where
    /// the suite runs, and a test that only drove the real predicate would assert the no-op.
    #[test]
    fn the_scope_is_taken_only_where_an_exec_is_otherwise_impossible() {
        // Outside the tree, a manager to ask, not already scoped, not opted out: the one case.
        assert!(
            exec_wants_scope(false, false, false, || true),
            "outside the user manager's tree an exec cannot be placed at all, and a transient \
             scope is the only way in"
        );

        // INSIDE the tree nothing is wrong, so nothing is paid - whatever the other three say. This
        // is every ordinary desktop, and it is the case that must stay free.
        for manager in [false, true] {
            for scoped in [false, true] {
                for opted_out in [false, true] {
                    assert!(
                        !exec_wants_scope(true, scoped, opted_out, || manager),
                        "inside the tree the placement already works: no scope, no systemd round \
                         trip (manager={manager}, scoped={scoped}, opted_out={opted_out})"
                    );
                }
            }
        }

        assert!(
            !exec_wants_scope(false, false, false, || false),
            "with no user manager there is nobody to create a scope, so the refusal stands and the \
             message must say so rather than suggesting a shell that cannot be made"
        );
        assert!(
            !exec_wants_scope(false, true, false, || true),
            "already inside kern's own scope: taking another would recurse forever"
        );
        assert!(
            !exec_wants_scope(false, false, true, || true),
            "KERN_NO_SCOPE means skip the systemd round trip, the same as it does for box and run"
        );
    }

    /// THE EXPENSIVE FACT IS NOT ASKED WHEN THE CHEAP ONES ALREADY DECIDE, and that is a cost
    /// contract rather than a style note. Three of the four inputs are an environment read or one
    /// procfs read; the fourth opens a socket to the user manager. Evaluated eagerly it would run on
    /// every `kern exec` on every host, including the overwhelming majority that are inside the tree
    /// and will not take a scope whatever it answers.
    #[test]
    fn the_manager_probe_is_not_run_when_the_cheap_facts_settle_it() {
        use std::cell::Cell;
        let asked = Cell::new(0u32);
        let probe = || {
            asked.set(asked.get() + 1);
            true
        };
        assert!(!exec_wants_scope(true, false, false, probe));
        assert_eq!(
            asked.get(),
            0,
            "inside the tree the answer is already known: the manager must not be probed"
        );

        let asked = Cell::new(0u32);
        let probe = || {
            asked.set(asked.get() + 1);
            true
        };
        assert!(!exec_wants_scope(false, true, false, probe));
        assert_eq!(asked.get(), 0, "already scoped: no probe either");

        let asked = Cell::new(0u32);
        let probe = || {
            asked.set(asked.get() + 1);
            true
        };
        assert!(exec_wants_scope(false, false, false, probe));
        assert_eq!(
            asked.get(),
            1,
            "and where it IS the deciding fact it must be asked, exactly once"
        );
    }

    /// THE NAME IS THE SAFETY PROPERTY, so it is pinned where it is written.
    ///
    /// `is_kern_box_leaf` accepts a leaf iff it starts with `kern-box-`, and a leaf kern accepts is
    /// one a later reap may `cgroup.kill`. The transient scope `kern exec` asks for holds the exec'd
    /// command, never a box: naming it `kern-box-…` would hand a reap the right to kill a command
    /// the box is still serving. The isolation crate pins the PARSER's answer for this name; this
    /// pins that the name kern actually asks systemd for is that one, which a rename would otherwise
    /// change while both halves kept passing.
    #[test]
    fn the_exec_scope_unit_is_not_named_like_a_box() {
        let src = std::fs::read_to_string("src/commands/start.rs")
            .or_else(|_| std::fs::read_to_string("crates/kern-cli/src/commands/start.rs"))
            .expect("the start source sits next to this test");
        let anchor = "--unit=kern-exec-";
        assert!(
            src.contains(anchor),
            "the exec scope must be named `kern-exec-<pid>.scope`: anything starting with \
             `kern-box-` is a leaf a reap may kill"
        );
        assert!(
            !src.contains("--unit=kern-box-exec"),
            "a `kern-box-` prefix on the exec scope would make it reapable as a box"
        );
    }

    /// ONE SPELLING OF A DERIVED CONDITION, pinned at the source.
    ///
    /// "Am I inside `user@<uid>.service`?" decides a doctor ROW and an exec DECISION. Two places
    /// computing one derived condition is this repository's recurring defect, and here the two
    /// outputs are read together: a row saying the host caps directly while `exec` acts as though it
    /// cannot would be a contradiction a reader has no way to resolve. The doctor called
    /// `inside_user_manager_tree` when this was written; if a later edit inlines the read again,
    /// this fails rather than letting the two drift.
    #[test]
    fn the_user_slice_question_is_asked_in_one_place() {
        let doctor = std::fs::read_to_string("src/doctor.rs")
            .or_else(|_| std::fs::read_to_string("crates/kern-cli/src/doctor.rs"))
            .expect("the doctor source sits next to this test");
        assert!(
            doctor.contains("inside_user_manager_tree()"),
            "the doctor must ASK the shared predicate rather than carry its own copy"
        );
        for line in doctor.lines() {
            assert!(
                !(line.contains("/proc/self/cgroup") && line.contains("user@")),
                "the doctor is computing the user-slice condition itself again: {line}"
            );
        }
    }

    /// The real predicate must agree with what this very process can read, which is the only
    /// statement about it that holds on every host this runs on. On a desktop both are true; in a
    /// container or a session outside the manager both are false. What is asserted is the AGREEMENT,
    /// never a particular answer, because a test that demanded `true` would fail on exactly the
    /// hosts the change is for.
    #[test]
    fn the_predicate_answers_what_this_process_cgroup_says() {
        let uid = unsafe { libc::getuid() };
        let raw = std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
        let expected = raw.contains(&format!("/user@{uid}.service/"));
        assert_eq!(
            kern_isolation::inside_user_manager_tree(),
            expected,
            "the predicate and this process's own cgroup line must not disagree: {raw:?}"
        );
    }

    /// `kern compose config` REFUSES A GPU SPEC THAT `up` WOULD REFUSE, and says why for a FILE.
    ///
    /// `config` is the verb a reader runs to ask whether their file will start. A spec kern cannot
    /// parse used to pass it and fail at `up`, which is the command whose whole job is to answer
    /// that question telling them the wrong answer.
    ///
    /// THE CHECK IS THE PARSER THE FLAG RUNS, not a copy. A second grammar here would drift from
    /// the one that owns it, and the drift would show as a file `config` accepts and `up` refuses,
    /// which is the defect this closes pointing the other way.
    #[test]
    fn compose_config_refuses_a_gpu_spec_that_up_would_refuse() {
        let svc = |spec: &str| crate::compose::ComposeBox {
            name: "trainer".into(),
            image: Some("alpine".into()),
            gpus: Some(spec.to_string()),
            ..Default::default()
        };
        // Every shape kern accepts passes, or `config` would refuse a file that starts.
        for good in ["all", "2", "count=all", "device=0", "device=0,1", "gpu=1"] {
            assert!(
                compose_gpu_spec_problem(&svc(good)).is_none(),
                "`gpus: {good}` starts and config must not refuse it"
            );
        }
        // And each refusal says why IN THE FILE'S VOCABULARY: a compose author never typed
        // `--gpus`, so a message about a command line would send them looking in the wrong place.
        for (bad, phrase) in [
            ("0", "two readings"),
            ("all,1", "cannot stand beside"),
            ("device=0,0", "named twice"),
            ("pippo", "HOW MANY"),
            ("device=x", "card index"),
        ] {
            let msg = compose_gpu_spec_problem(&svc(bad))
                .unwrap_or_else(|| panic!("`gpus: {bad}` must be refused by config"));
            assert!(msg.contains(phrase), "{bad}: {msg}");
            assert!(msg.contains("trainer") && msg.contains(bad), "{bad}: {msg}");
            assert!(!msg.contains("--gpus"), "a file did not type a flag: {msg}");
        }
        // A service that asks for no card has nothing to check.
        assert!(compose_gpu_spec_problem(&crate::compose::ComposeBox {
            name: "web".into(),
            image: Some("alpine".into()),
            ..Default::default()
        })
        .is_none());
    }

    /// A GPU ASKED FOR BY A COMPOSE FILE NEEDS THE OPERATOR'S GRANT, in both of the file's spellings.
    ///
    /// A GPU is a device grant, and the rule that governs `devices:` governs this: a policy a
    /// downloaded file can defeat is not a policy. The two compose keys that can ask for a card
    /// (`gpus:` and `deploy.resources.reservations.devices`) are folded into ONE field by the parser,
    /// so the gate reads one thing and a file cannot reach the hardware by picking the other spelling.
    ///
    /// Asserted through the gate itself with the acknowledgement off AND on, because a refusal nobody
    /// can lift is a different defect from one that never fires.
    #[test]
    fn a_compose_gpu_request_needs_the_operators_grant() {
        // `device_grant_problem` reads the operator's config, located through process-global env.
        let _g = crate::env_guard();
        for spec in ["all", "2", "device=0,1"] {
            let b = crate::compose::ComposeBox {
                name: "trainer".into(),
                image: Some("alpine".into()),
                gpus: Some(spec.to_string()),
                ..Default::default()
            };
            let boxes = vec![b];
            let msg = device_grant_problem(&boxes, false)
                .unwrap_or_else(|| panic!("`gpus: {spec}` without the grant must be refused"));
            assert!(
                msg.contains("trainer") && msg.contains(spec),
                "the refusal names the service and what it asked for: {msg}"
            );
            assert!(
                msg.contains("--allow-device-grants"),
                "and the acknowledgement that lifts it, which lives where the file cannot reach: {msg}"
            );
            assert!(
                device_grant_problem(&boxes, true).is_none(),
                "the operator's flag lifts it, as it does for `devices:` and a vgpio profile"
            );
        }
        // POSITIVE CONTROL: a service that asks for no card is never gated, or every stack would need
        // the flag to start.
        let plain = vec![crate::compose::ComposeBox {
            name: "web".into(),
            image: Some("alpine".into()),
            ..Default::default()
        }];
        assert!(
            device_grant_problem(&plain, false).is_none(),
            "a service with no GPU request must not need the operator's grant"
        );
    }
}

/// `:ro` ON A DEVICE NODE IS A BELIEF, AND IT IS NAMED NOW.
///
/// `MS_RDONLY` governs the FILESYSTEM of a bind, not writes through a node to the driver. Measured
/// 2026-11-12: a write to a `:ro`-bound `/dev/null` is ACCEPTED and reaches the driver, `O_RDWR` on
/// one OPENS, and the control, a regular file bound `:ro`, gives EROFS. A caller writing
/// `-v /dev/x:/dev/x:ro` to keep a box from writing to a device got nothing of the kind, in silence.
///
/// THE FLAG IS NOT DROPPED, which is what this pins: on a bind whose source is a DIRECTORY of nodes
/// the read-only mount still stops the box creating entries in it, so turning the warning into a
/// behaviour change would take a real property away. The warning itself is verified by running the
/// binary, because it goes to stderr: a `:ro` device bind prints it, a `:ro` regular file does not,
/// and a device bound read-write does not.
#[test]
fn a_read_only_device_bind_keeps_its_flag_and_is_still_accepted() {
    // `resolve_volume` reads process-global environment to resolve a bind source, so the whole body
    // holds the harness's lock: without it this races every other test in the binary, which the
    // harness asserts rather than letting it be intermittent.
    let _g = crate::env_guard();
    use std::os::unix::fs::FileTypeExt;
    let device = std::path::Path::new("/dev/null");
    if !std::fs::metadata(device)
        .map(|m| m.file_type().is_char_device())
        .unwrap_or(false)
    {
        eprintln!("skip: no /dev/null character device on this host");
        return;
    }

    let got = crate::commands::resolve_volume("/dev/null", "/d", true, "-v /dev/null:/d:ro")
        .expect("a device bind is still accepted");
    assert!(
        got.read_only,
        "the flag must survive: a read-only bind over a DIRECTORY of nodes still stops the box \
         creating entries in it"
    );
    assert_eq!(got.target, "/d");

    // POSITIVE CONTROL in the other direction, so the assertion above is the flag being carried
    // rather than a field that is always true.
    let rw = crate::commands::resolve_volume("/dev/null", "/d", false, "-v /dev/null:/d")
        .expect("a device bind is still accepted");
    assert!(
        !rw.read_only,
        "a bind with no `:ro` must not become read-only"
    );
}

/// THE SUB-UID RANGE BUYS THE `setgroups` CLEAR, so a box with groups to clear always gets it.
///
/// `range_buys_nothing` is a latency optimisation: it drops the default range for a box whose
/// capability set cannot use it, worth a measured 985 us of a cold image box. Its doc said in as many
/// words that this "is NOT a security boundary, and nothing here relaxes one", on the grounds that
/// the range only buys what `--cap-drop ALL` already refuses. It enumerated the consumers it knew
/// (`chown`, an identity change, and later `kern exec -u`) and missed the one that is a boundary.
///
/// The kernel will not accept an unprivileged single-gid map until `/proc/self/setgroups` is `deny`,
/// and after `deny` setgroups is EPERM for the life of the namespace, so a single-uid box cannot drop
/// the caller's inherited supplementary groups. Measured 2026-11-11 on a host file the group class
/// decides (`/var/log/kern.log.2.gz`, `syslog:adm 0640`, no ACL, no `other` bit, caller in `adm`)
/// bound with `-v`, with the host itself as the positive control:
///
///   default box                     DENIED     host Groups empty
///   --cap-drop ALL                  READ_OK    host Groups: all 14 of the caller's
///   --security-profile untrusted    READ_OK    host Groups: all 14 of the caller's
///   --cap-drop ALL --uid-range      DENIED     the range IS the mechanism
///   host, as the caller             READ_OK
///
/// The two surfaces that most explicitly promise a tighter box, one of them named `untrusted`, gave
/// it more of the caller's host group reach than the default. After the fix both read DENIED and
/// both carry an empty host `Groups` read from OUTSIDE the namespace, which is the only place the
/// difference is visible: inside, an unmapped kgid renders as 65534 and `getgroups` cannot name it.
#[test]
fn the_uid_range_is_kept_whenever_there_are_groups_to_drop() {
    use super::imagecache::range_buys_nothing_for;
    let none: &[String] = &[];
    let all: &[String] = &["ALL".to_string()];
    let chown: &[String] = &["CHOWN".to_string()];

    // THE DEFECT, in one line: the same capability set, and the answer now turns on whether there is
    // anything to clear.
    assert!(
        !range_buys_nothing_for(false, all, none, true),
        "a caller with inherited groups must keep the range: it is what clears them"
    );
    assert!(
        range_buys_nothing_for(false, all, none, false),
        "a caller with no inherited group has nothing to clear, so the 985 us is still saved"
    );

    // The profile promotes itself to `cap-drop ALL`, and the two must agree: a profile that stopped
    // implying the drop would silently re-cost the millisecond, and one that stopped implying the
    // GROUPS would silently re-open this.
    assert!(
        !range_buys_nothing_for(true, none, none, true),
        "`--security-profile untrusted` with groups to clear must keep the range"
    );
    assert!(
        range_buys_nothing_for(true, none, none, false),
        "`--security-profile untrusted` with no groups keeps the old answer"
    );

    // THE PRE-EXISTING HALVES, unchanged, so this test also pins what the fix must not break.
    assert!(
        !range_buys_nothing_for(false, all, chown, false),
        "any --cap-add puts the range back, groups or not"
    );
    assert!(
        !range_buys_nothing_for(false, none, none, false),
        "a box that drops nothing was never in scope for this rule"
    );
    // Case-insensitive, because `caps::resolve` accepts `all` and `ALL` and refuses `CAP_ALL`.
    assert!(
        range_buys_nothing_for(false, &["all".to_string()], none, false),
        "lowercase `all` is the same request"
    );
}

/// ⛔ A MISSING DEVICE IS NOT A MISSING DIRECTORY.
///
/// MEASURED 2026-11-12: compose `devices: [/dev/nvidia-nvlink0:...]`, a node no NVIDIA driver
/// creates, previewed clean under `config` (exit 0), and `up` then refused it telling the reader to
/// "Create it first". A device node is made by its driver; the only things a caller can "create" in
/// its place are a fake `mknod` or an empty directory, and the branch this guards was the one that
/// calls `create_dir_all`. Docker refuses the same request ("error gathering device information").
///
/// THE PATH IS DERIVED, NOT HARD-CODED, so the test cannot go green on a host that happens to have
/// a node by that name: it is a name made unique to this process.
#[test]
fn a_missing_source_under_dev_is_a_missing_device_and_nothing_else_is() {
    use super::missing_device_source;
    let absent = format!("/dev/kern-test-no-such-device-{}", std::process::id());
    assert!(
        !std::path::Path::new(&absent).exists(),
        "the fixture must not exist, or this test measures nothing"
    );
    let msg = missing_device_source("x", &absent).expect("an absent /dev source is refused");
    assert!(
        msg.contains("not a device on this host") && msg.contains("its driver"),
        "the cause is the hardware, not a missing path: {msg}"
    );
    // ⛔ AND THE OLD REMEDY IS GONE: it is the sentence that cannot work for a device.
    assert!(
        !msg.contains("Create it first"),
        "a device node cannot be created by the caller: {msg}"
    );
    // A NODE THAT EXISTS IS NOT TOUCHED: every real grant goes through this same branch.
    assert_eq!(missing_device_source("x", "/dev/null"), None);
    // WHOLE COMPONENTS: these are not /dev, and a missing one of them must stay on the
    // create-it path that docker's own samples rely on.
    for other in [
        "/devices/kern-test-x",
        "/dev2/kern-test-x",
        "/tmp/kern-test-no-such-dir-xyz",
        "relative/dev/x",
    ] {
        assert_eq!(
            missing_device_source("x", other),
            None,
            "{other} is not under /dev and keeps the create-it behaviour"
        );
    }
}

/// ⛔ THE GPU GATE NAMES EVERY SERVICE IT IS ABOUT TO HAND A CARD TO.
///
/// MEASURED 2026-11-12 on NVIDIA's accelerated-computing-hub stdpar tutorial: four services take the
/// card through one `&gpu-config` anchor and the gate named `base` alone, so an operator granting
/// after reading it gave cards to four services believing it was one. One asker keeps the old
/// sentence word for word; several get one sentence with all of them.
#[test]
fn the_gpu_gate_names_every_service_that_asks_and_one_asker_keeps_its_sentence() {
    use super::device_grant_problem;
    // The gate reads the operator's config through `KERN_CONFIG`, which other tests set.
    let _g = crate::env_guard();
    if super::device_grants_allowed_by_config() || super::gpu_grants_allowed_by_config() {
        eprintln!(
            "skip: this user's own kern.toml already allows device or GPU grants, so the gate is \
             open and there is no sentence to read"
        );
        return;
    }
    let stack = |services: &[(&str, bool)]| {
        let mut y = String::from("services:\n");
        for (name, gpu) in services {
            y.push_str(&format!("  {name}:\n    image: alpine\n"));
            if *gpu {
                y.push_str("    gpus: all\n");
            }
        }
        crate::compose::parse(&y).expect("fixture parses")
    };
    let many = device_grant_problem(
        &stack(&[
            ("base", true),
            ("db", false),
            ("jupyter", true),
            ("nsys", true),
        ]),
        false,
    )
    .expect("three services ask, so the gate speaks");
    for name in ["'base'", "'jupyter'", "'nsys'"] {
        assert!(many.contains(name), "{name} must be named: {many}");
    }
    assert!(
        !many.contains("'db'"),
        "a service that asks for nothing is not named: {many}"
    );
    assert!(many.starts_with("3 services"), "{many}");
    let one = device_grant_problem(&stack(&[("facet", true)]), false).expect("one service asks");
    assert!(
        one.starts_with("service 'facet' asks for a GPU (all) and nothing granted it"),
        "a single asker keeps the sentence it always had: {one}"
    );
    // And the gate's own decision is untouched: granted, it says nothing.
    assert_eq!(
        device_grant_problem(&stack(&[("base", true), ("jupyter", true)]), true),
        None
    );
}

/// `allow_gpu_grants` GRANTS THE GPU AND NOTHING ELSE.
///
/// The key is the operator's one-time decision Docker's users make by installing the NVIDIA
/// container toolkit. Under it every GPU spelling a file can write passes (`gpus:`, which a `deploy`
/// reservation lands in, `runtime: nvidia`, a `nvidia.com/gpu` CDI name), and every other device is
/// still refused: a `devices:` node, a CDI name of another class, one mixed into a GPU list. Without
/// it the GPU is refused and the sentence names the key; `allow_device_grants` still opens all.
#[test]
fn allow_gpu_grants_grants_the_gpu_and_nothing_else() {
    // The gate reads KERN_HOST_SHARED (the Mac case), so the environment is held.
    let _g = crate::env_guard();
    use super::{device_grant_problem_under, Grants};
    let svc = |f: &dyn Fn(&mut crate::compose::ComposeBox)| {
        let mut b = crate::compose::ComposeBox {
            name: "p-train".into(),
            image: Some("alpine".into()),
            ..Default::default()
        };
        f(&mut b);
        vec![b]
    };
    let gpus_only = Grants {
        all: false,
        gpus: true,
    };
    let none = Grants::default();
    let all = Grants {
        all: true,
        gpus: false,
    };
    let gpu_spellings = [
        svc(&|b| b.gpus = Some("all".into())),
        svc(&|b| b.gpus = Some("device=1".into())),
        svc(&|b| b.runtime_nvidia = true),
        svc(&|b| b.device = Some("nvidia.com/gpu=0".into())),
        svc(&|b| b.device = Some("nvidia.com/gpu=0,nvidia.com/gpu=1".into())),
    ];
    for boxes in &gpu_spellings {
        assert_eq!(
            device_grant_problem_under(boxes, gpus_only),
            None,
            "a GPU under allow_gpu_grants: {:?}",
            (&boxes[0].gpus, boxes[0].runtime_nvidia, &boxes[0].device)
        );
        let refused = device_grant_problem_under(boxes, none).unwrap_or_default();
        assert!(
            refused.contains("allow_gpu_grants (GPUs only)"),
            "without a grant the GPU is refused, naming the narrow key: {refused}"
        );
        assert_eq!(device_grant_problem_under(boxes, all), None);
    }
    let not_gpus = [
        svc(&|b| b.devices = vec!["/dev/kvm:/dev/kvm".into()]),
        svc(&|b| b.device = Some("vendor.com/fpga=0".into())),
        svc(&|b| b.device = Some("nvidia.com/gpu=0,vendor.com/fpga=0".into())),
        svc(&|b| b.device = Some("nvidia.com/gpu=".into())),
        svc(&|b| {
            b.gpus = Some("all".into());
            b.devices = vec!["/dev/kvm:/dev/kvm".into()];
        }),
    ];
    for boxes in &not_gpus {
        assert!(
            device_grant_problem_under(boxes, gpus_only).is_some(),
            "not a GPU, so allow_gpu_grants does not cover it: {:?}",
            (&boxes[0].devices, &boxes[0].device)
        );
        assert_eq!(device_grant_problem_under(boxes, all), None);
    }
    // A file asking for a GPU twice is malformed whatever was granted.
    let twice = svc(&|b| {
        b.gpus = Some("all".into());
        b.device = Some("nvidia.com/gpu=0".into());
    });
    assert!(device_grant_problem_under(&twice, gpus_only).is_some());
    // And the key parses from `[kern]`, off by default.
    let on =
        crate::config::parse("[kern]\nallow_gpu_grants = true\n").map(|c| c.kern.allow_gpu_grants);
    assert_eq!(on, Ok(true));
    let off = crate::config::parse("[kern]\n").map(|c| c.kern.allow_gpu_grants);
    assert_eq!(off, Ok(false));
}

/// ⛔ THE HOST'S /dev/shm IS REFUSED AS A BIND SOURCE, ONE OBJECT IN IT IS NOT.
///
/// MEASURED 2026-11-12: `-v /dev/shm:/dev/shm` made an object the host created there readable and
/// writable from inside the box, which is half of the IPC boundary kern refuses as `ipc: host`. The
/// paths are canonicalised by the caller, so the test asks with canonical paths too, and derives
/// /dev/shm's from the host rather than assuming it.
#[test]
fn the_host_shm_mount_is_refused_and_a_single_object_or_another_path_is_not() {
    use super::host_ipc_source_refusal;
    let Ok(shm) = std::fs::canonicalize("/dev/shm") else {
        eprintln!("skip: this host has no /dev/shm to refuse");
        return;
    };
    let msg = host_ipc_source_refusal("x", &shm).expect("the host's shm itself is refused");
    assert!(
        msg.contains("--shm-size") && msg.contains("ipc: host"),
        "the refusal gives the remedy and names the boundary: {msg}"
    );
    assert_eq!(host_ipc_source_refusal("x", &shm.join("one-object")), None);
    assert_eq!(
        host_ipc_source_refusal("x", std::path::Path::new("/tmp")),
        None
    );
    // THE OTHER POSIX IPC FILESYSTEM. A queue created on the host was measured visible through
    // `-v /dev/mqueue:/x`, so the mount itself is refused with its own reason, and a name beside it
    // is not.
    if let Ok(mq) = std::fs::canonicalize("/dev/mqueue") {
        let m = host_ipc_source_refusal("x", &mq).expect("the host's mqueue mount is refused");
        assert!(
            m.contains("message queues") && m.contains("ipc: host"),
            "{m}"
        );
        assert!(
            !m.contains("--shm-size"),
            "the shm remedy is not offered for queues: {m}"
        );
    }
    assert_eq!(
        host_ipc_source_refusal("x", std::path::Path::new("/dev/mqueue-not")),
        None
    );
    // A LINK TO IT is the same mount: where the host has one, its canonical path must be refused.
    if let Ok(via_link) = std::fs::canonicalize("/run/shm") {
        if via_link == shm {
            assert!(host_ipc_source_refusal("x", &via_link).is_some());
        }
    }
}

/// Which binds get docker's ownership: the caller's host paths, only as real root, never a named
/// volume (kern's own storage, written under kern's map since it was made).
#[test]
fn idmapped_binds_are_the_callers_host_paths_and_only_as_real_root() {
    let _g = crate::env_guard();
    let named = crate::volume::volumes_dir().join("cache").join("data");
    let vols = vec![
        kern_isolation::Volume {
            source: "/srv/config".into(),
            target: "/config".into(),
            read_only: false,
        },
        kern_isolation::Volume {
            source: named.to_string_lossy().into_owned(),
            target: "/cache".into(),
            read_only: false,
        },
        kern_isolation::Volume {
            source: "/srv/media".into(),
            target: "/media".into(),
            read_only: true,
        },
    ];
    assert_eq!(
        super::idmap_bind_candidates(&vols, true),
        vec![
            ("/srv/config".to_string(), "/config".to_string()),
            ("/srv/media".to_string(), "/media".to_string()),
        ]
    );
    assert!(super::idmap_bind_candidates(&vols, false).is_empty());
}

/// ⛔ THE HOME A WIDENED PROJECT ROOT MUST NOT HOLD IS NOT TAKEN FROM `$HOME` ALONE. With it unset there
/// was nothing to compare and a dotfiles repository was adopted; under `sudo` (`HOME=/root`) the
/// user's own home was not protected. FOUND BY AUDIT. The password database's home for this uid is
/// in the list whatever `$HOME` says, and with no home known nothing is adopted.
#[test]
fn the_protected_homes_come_from_the_password_database_and_none_known_adopts_nothing() {
    let _g = crate::env_guard();
    let me =
        super::passwd_home(unsafe { libc::getuid() }).and_then(|h| std::fs::canonicalize(h).ok());
    let file = std::env::temp_dir();
    let saved = crate::global_env_str("HOME").ok();
    crate::unset_global_env("HOME");
    let unset = super::homes_to_protect(&file);
    crate::set_global_env("HOME", "/root");
    let as_root = super::homes_to_protect(&file);
    match saved {
        Some(h) => crate::set_global_env("HOME", &h),
        None => crate::unset_global_env("HOME"),
    }
    if let Some(me) = me {
        assert!(
            unset.contains(&me),
            "HOME unset lost the real home: {unset:?}"
        );
        assert!(
            as_root.contains(&me),
            "HOME=/root lost the real home: {as_root:?}"
        );
    }
    let repo = std::env::temp_dir().join(format!("kern-ut-gitroot-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&repo);
    std::fs::create_dir_all(repo.join(".git")).expect("dir");
    std::fs::create_dir_all(repo.join("sub")).expect("dir");
    let base = std::fs::canonicalize(repo.join("sub")).expect("canonical");
    let elsewhere = vec![std::path::PathBuf::from("/nonexistent-home")];
    let adopted = super::git_project_root(&base, &elsewhere);
    let none_known = super::git_project_root(&base, &[]);
    let holds_home = super::git_project_root(&base, &[base.join("me")]);
    let _ = std::fs::remove_dir_all(&repo);
    assert!(
        adopted.is_some(),
        "a repository away from every home was not adopted"
    );
    assert!(
        none_known.is_none(),
        "with no home known a repository was adopted"
    );
    assert!(
        holds_home.is_none(),
        "a repository holding a home was adopted"
    );
}

/// A `Restart=always` unit between two runs is `activating`, which is the policy working, not a
/// start that failed; `failed` and `inactive` are.
#[test]
fn a_unit_waiting_to_restart_came_up_and_a_failed_one_did_not() {
    for s in ["active", "activating", "reloading"] {
        assert_eq!(super::unit_came_up(s), Some(true), "{s}");
    }
    for s in ["failed", "inactive"] {
        assert_eq!(super::unit_came_up(s), Some(false), "{s}");
    }
    // On the way between two runs of a `Restart=always` service, or not yet known: read again.
    for s in ["deactivating", ""] {
        assert_eq!(super::unit_came_up(s), None, "{s:?}");
    }
}

/// A `--restart` box kept only by its unit (no `--keep`) is listed from the unit's argv, split by
/// the CLI's own parser: the image apart, the workload as the command, the last run's code from its
/// exit record. Grok round 7, case 41: the box was invisible between runs, then listed with its
/// flags as the command and no image.
#[test]
fn a_unit_only_box_is_listed_with_its_image_command_and_last_code() {
    let _g = crate::env_guard();
    let base = std::env::temp_dir().join(format!("kern-unitonly-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    struct Restore(
        Vec<(&'static str, Option<std::ffi::OsString>)>,
        std::path::PathBuf,
    );
    impl Drop for Restore {
        fn drop(&mut self) {
            for (k, v) in &self.0 {
                match v {
                    Some(v) => crate::set_global_env(k, v),
                    None => crate::unset_global_env(k),
                }
            }
            let _ = std::fs::remove_dir_all(&self.1);
        }
    }
    let keys = ["XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_RUNTIME_DIR"];
    let _restore = Restore(
        keys.iter().map(|k| (*k, crate::global_env(k))).collect(),
        base.clone(),
    );
    for k in keys {
        let d = base.join(k);
        assert!(std::fs::create_dir_all(d.join("kern")).is_ok());
        crate::set_global_env(k, &d);
    }
    let units = base.join("XDG_CONFIG_HOME/systemd/user");
    assert!(std::fs::create_dir_all(&units).is_ok());
    std::fs::write(
        units.join("kern-uo1.service"),
        "[Unit]\nDescription=kern box uo1\n[Service]\nExecStart=\"/bin/kern\" \"run\" \"--name\" \
         \"uo1\" \"-e\" \"A=1\" \"-p\" \"18081:80\" \"alpine:3.21\" \"sh\" \"-c\" \"exit 1\"\n\
         X-KernManagedBox=uo1\n",
    )
    .expect("a unit");
    // A unit someone else wrote under a kern-like name is not a box.
    std::fs::write(
        units.join("kern-other.service"),
        "[Service]\nExecStart=/bin/true\n",
    )
    .expect("a foreign unit");
    // Its last run's exit record, in the layout `set_box_exit` writes (code, name, pod, command).
    let waitexit = base.join("XDG_RUNTIME_DIR/kern/waitexit");
    assert!(std::fs::create_dir_all(&waitexit).is_ok());
    std::fs::write(
        waitexit.join(format!("{}-9", i32::MAX - 13)),
        "1\nuo1\n\nsh -c exit 1\n",
    )
    .expect("an exit record");

    assert_eq!(super::managed_unit_names(), vec!["uo1".to_string()]);
    let Some(k) = super::unit_only_box("uo1") else {
        panic!("the unit-only box is not listed");
    };
    assert_eq!(k.meta.image, "alpine:3.21", "the image");
    assert_eq!(k.command, "sh -c exit 1", "the workload alone, no flags");
    assert_eq!(k.meta.last_exit, Some(1), "the last run's code");
    assert!(super::unit_only_box("other").is_none());
}

/// What `systemctl show` says of a `--restart` unit, read for a box the caller saw not live: every
/// state on the way between two runs is `restarting`, including `active` (the next supervisor is up,
/// the box not yet registered); the last code only while systemd holds an EXIT (CLD_EXITED = 1),
/// never a signal's number.
#[test]
fn unit_runs_read_the_gap_and_only_an_exit_code() {
    let r = |t: &str| super::parse_unit_runs(t);
    for s in ["activating", "deactivating", "active"] {
        assert!(r(&format!("ActiveState={s}\n")).restarting, "{s}");
    }
    for s in ["inactive", "failed", ""] {
        assert!(!r(&format!("ActiveState={s}\n")).restarting, "{s}");
    }
    let between = r("ActiveState=activating\nNRestarts=3\nExecMainCode=1\nExecMainStatus=7\n");
    assert_eq!(
        between,
        super::UnitRuns {
            restarting: true,
            restarts: 3,
            last_code: Some(7)
        }
    );
    assert_eq!(
        r("ActiveState=activating\nExecMainCode=2\nExecMainStatus=9\n").last_code,
        None,
        "a signal number is not an exit code"
    );
    assert_eq!(
        r("ActiveState=active\nExecMainCode=0\nExecMainStatus=0\n").last_code,
        None,
        "a running process has no code yet"
    );
}

/// `kern rename` of a box a unit runs rewrites the unit for the new name: the description, the
/// marker and the name in `ExecStart` (`--name`, `--name=`, or `kern box`'s positional), and
/// nothing else, not the workload's own `--name` nor a word equal to the name in its command.
#[test]
fn a_unit_is_rewritten_for_the_new_name_and_only_the_name() {
    let unit = "[Unit]\nDescription=kern box web\nX-KernManagedBox=web\nX-KernRestart=always\n\n\
                [Service]\nType=simple\nExecStart=\"/k\" \"run\" \"--keep\" \"--name\" \"web\" \
                \"-e\" \"A=a b\" \"alpine:3.21\" \"sh\" \"-c\" \"echo \\\"web\\\" --name web\"\n\
                MemoryMax=1024\n";
    let Some(out) = super::unit_text_renamed(unit, "web", "api") else {
        panic!("a unit kern wrote for 'web' is renamed");
    };
    assert!(out.contains("Description=kern box api\n"), "{out}");
    assert!(out.contains("X-KernManagedBox=api\n"), "{out}");
    assert!(
        out.contains("X-KernRestart=always\n") && out.contains("MemoryMax=1024\n"),
        "{out}"
    );
    assert!(
        out.contains(
            "ExecStart=\"/k\" \"run\" \"--keep\" \"--name\" \"api\" \"-e\" \"A=a b\" \
             \"alpine:3.21\" \"sh\" \"-c\" \"echo \\\"web\\\" --name web\"\n"
        ),
        "only kern's --name moves, the workload's text stays: {out}"
    );
    let boxed = "X-KernManagedBox=b\nExecStart=\"/k\" \"box\" \"--keep\" \"b\" \"--image\" \"b\"\n";
    assert_eq!(
        super::unit_text_renamed(boxed, "b", "c").as_deref(),
        Some("X-KernManagedBox=c\nExecStart=\"/k\" \"box\" \"--keep\" \"c\" \"--image\" \"b\"\n"),
        "the positional name moves, an image called like the box does not"
    );
    let eq = "X-KernManagedBox=w\nExecStart=\"/k\" \"run\" \"--name=w\" \"img\"\n";
    assert!(super::unit_text_renamed(eq, "w", "z").is_some_and(|t| t.contains("\"--name=z\"")));
    assert_eq!(
        super::unit_text_renamed(unit, "other", "x"),
        None,
        "a unit of another box is not rewritten"
    );
    // The tokenizer keeps a quoted argument with spaces and escapes whole.
    assert_eq!(
        super::exec_tokens("\"a b\" \"c\\\"d\" bare"),
        vec!["\"a b\"", "\"c\\\"d\"", "bare"]
    );
}

/// The unit that hands a running box over to its new name is not a kern box's unit (no list shows
/// it), and its script quotes the paths it is given.
#[test]
fn the_handover_unit_is_not_a_box_and_quotes_its_paths() {
    let text = super::unit_text_handover(
        "/h/o'k/kern-a.service",
        "kern-b.service",
        "/usr/bin/systemctl",
    );
    assert!(!text.contains(super::MANAGED_MARKER), "{text}");
    assert!(
        !text.lines().any(|l| l.starts_with("Description=kern box ")),
        "{text}"
    );
    assert!(
        text.contains("Restart=always"),
        "it runs at the box's next exit: {text}"
    );
    assert!(
        text.contains("'/h/o'\\\\''k/kern-a.service'"),
        "a quote in the path is closed: {text}"
    );
    assert!(text.contains("start 'kern-b.service'"), "{text}");
    assert!(
        text.contains("; exit 0"),
        "a target already gone must not leave it failed: {text}"
    );
    assert_eq!(
        super::handover_target(&text),
        Some("kern-b.service"),
        "it says where it hands over"
    );
    assert_eq!(
        super::handover_target("[Unit]\nDescription=kern box b\n"),
        None
    );
}

/// The policy a kept box's record asks for, in each spelling, and `no` for a record without one.
#[test]
fn a_recorded_policy_reads_every_spelling() {
    use super::RestartPolicy as P;
    let os = |a: &[&str]| a.iter().map(std::ffi::OsString::from).collect::<Vec<_>>();
    let p = |a: &[&str]| super::recorded_policy(&os(a));
    assert_eq!(
        p(&["box", "w", "--restart", "always", "--image", "a"]),
        P::Always
    );
    assert_eq!(
        p(&["box", "w", "--restart=unless-stopped"]),
        P::UnlessStopped
    );
    assert_eq!(p(&["box", "w", "--restart", "on-failure:3"]), P::OnFailure);
    assert_eq!(
        p(&["box", "w", "--restart", "--image", "a"]),
        P::OnFailure,
        "a bare one"
    );
    assert_eq!(p(&["box", "w", "--image", "a"]), P::No);
    assert_eq!(
        p(&["box", "w", "--", "app", "--restart", "always"]),
        P::No,
        "the workload's"
    );
}

/// A kept row between two runs of its policy is `restarting` in `--format` and in Docker's JSON
/// line, as the table and `--json` say; stopped it is `exited`.
#[test]
fn a_kept_row_between_runs_formats_as_restarting() {
    let _g = crate::env_guard();
    let mut k = crate::keepbox::KeptBox {
        name: "loop".into(),
        meta: crate::keepbox::Meta {
            created: 100,
            last_exit: None,
            image: "alpine:3.21".into(),
            cwd: String::new(),
            image_id: String::new(),
        },
        command: "sh -c exit 1".into(),
        labels: Vec::new(),
        exited_ago: None,
        unit: Some(super::UnitRuns {
            restarting: true,
            restarts: 2,
            last_code: Some(1),
        }),
    };
    let ctx = super::PsCtx {
        now: 160,
        service: None,
        image: None,
        docker_command: None,
    };
    let f = |t: &str, k: &crate::keepbox::KeptBox| super::render_ps_format_ctx(t, k, &ctx).ok();
    assert_eq!(f("{{.State}}", &k).as_deref(), Some("restarting"));
    assert!(f("{{.Status}}", &k).is_some_and(|s| s.starts_with("Restarting (1) ")));
    let line = super::render_ps_docker_json(&k, &ctx).unwrap_or_default();
    assert!(
        line.contains("\"State\":\"restarting\"") && line.contains("\"Names\":\"loop\""),
        "{line}"
    );
    k.unit = None;
    k.meta.last_exit = Some(3);
    assert_eq!(f("{{.State}}", &k).as_deref(), Some("exited"));
}

/// A `kern stop` run by a box's own unit (an `ExecStartPre`) is told apart from one run anywhere else
/// by its cgroup: the unit's own, or below it, and not a unit whose name merely starts the same.
#[test]
fn a_process_in_a_box_unit_reads_as_inside_it() {
    let unit = "kern-memebot-pg.service";
    let base = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/";
    assert!(crate::commands::cgroup_text_names_unit(
        &format!("{base}kern-memebot-pg.service\n"),
        unit
    ));
    assert!(crate::commands::cgroup_text_names_unit(
        &format!("{base}kern-memebot-pg.service/supervisor\n"),
        unit
    ));
    assert!(!crate::commands::cgroup_text_names_unit(
        &format!("{base}kern-memebot-pg2.service\n"),
        unit
    ));
    assert!(!crate::commands::cgroup_text_names_unit(
        "0::/user.slice/user-1000.slice/session-3.scope\n",
        unit
    ));
    assert!(!crate::commands::cgroup_text_names_unit("", unit));
}

/// A box systemd starts reads its key from the environment of the user's systemd: a name that is only the
/// beginning, or the value, of another variable is not that variable.
#[test]
fn a_key_systemd_does_not_have_is_named() {
    let named = |n: &[&str]| n.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let env = b"HOME=/h\nAPI_KEY_OLD=1\nX=API_KEY=2\nTOKEN=\n";
    assert_eq!(
        super::start::a_variable_not_in(&named(&["TOKEN", "HOME"]), env),
        None
    );
    assert_eq!(
        super::start::a_variable_not_in(&named(&["HOME", "API_KEY"]), env),
        Some("API_KEY")
    );
    assert_eq!(
        super::start::a_variable_not_in(&named(&["API_KEY"]), b""),
        Some("API_KEY")
    );
    assert!(super::start::refuse_a_key_systemd_has_not(&named(&[
        "host=example.com,header=X-Key,file=/k"
    ]))
    .is_ok());
    let why = super::start::refuse_a_key_systemd_has_not(&named(&[
        "host=example.com,header=X-Key,env=KERN_NO_SUCH_KEY",
    ]));
    assert!(why.is_err_and(|e| e.to_string().contains("env=KERN_NO_SUCH_KEY")));
}

/// `kern build --no-cache` replaces a layer that another build may be mounting: its path is there at
/// every instant, the new content ends up in it, and every old layer is kept aside.
#[test]
fn a_replaced_layer_is_never_missing() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let lc = std::env::temp_dir().join(format!("kern-replace-layer-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&lc);
    let dest = lc.join("0123456789abcdef0123456789abcdef");
    std::fs::create_dir_all(&dest).unwrap();
    std::fs::write(dest.join("n"), "0").unwrap();
    let done = AtomicBool::new(false);
    let missing = std::thread::scope(|s| {
        let reader = s.spawn(|| {
            let mut missing = 0u32;
            // Relaxed: the flag only ends the loop, it publishes no other data.
            while !done.load(Ordering::Relaxed) {
                missing += u32::from(std::fs::symlink_metadata(&dest).is_err());
            }
            missing
        });
        let replaced: Result<(), String> = (1..=2000).try_for_each(|i| {
            let content = lc.join("staging");
            std::fs::create_dir(&content).map_err(|e| e.to_string())?;
            std::fs::write(content.join("n"), i.to_string()).map_err(|e| e.to_string())?;
            crate::commands::imagecache::replace_layer(&content, &dest, &lc)
                .map_err(|e| e.to_string())
        });
        done.store(true, Ordering::Relaxed);
        replaced.unwrap();
        reader.join().unwrap()
    });
    let last = std::fs::read_to_string(dest.join("n")).unwrap();
    let kept = std::fs::read_dir(&lc).unwrap().count();
    std::fs::remove_dir_all(&lc).unwrap();
    assert_eq!(missing, 0, "the layer was missing {missing} times");
    assert_eq!(last, "2000");
    assert_eq!(kept, 2001, "one layer in place and 2000 kept aside");
}

/// A VIRTUAL DISK SAYS `rotational` 1 WHATEVER IS UNDER IT: in Lima, on a Mac with an SSD, `kern top`
/// said "HDD". Not known is not written.
#[test]
fn a_disk_that_cannot_know_its_kind_is_called_neither() {
    let kind = super::disk_is_ssd;
    assert_eq!(kind("nvme0n1", "Samsung 980", Some("0\n")), Some(true));
    assert_eq!(kind("sda", "WDC WD40EZRZ", Some("1\n")), Some(false));
    for (name, model) in [
        ("vda", ""),
        ("xvda", ""),
        ("sda", "Virtual Disk"),
        ("sda", "QEMU HARDDISK"),
        ("sdb", "VBOX HARDDISK"),
        ("sda", "VMware Virtual S"),
    ] {
        assert_eq!(kind(name, model, Some("1\n")), None, "{name} {model}");
        assert_eq!(kind(name, model, Some("0\n")), None, "{name} {model}");
    }
    assert_eq!(kind("sda", "", None), None, "a disk that says nothing");
}

/// A number and its noun agree, in every line that counts containers.
#[test]
fn a_count_agrees_with_its_noun() {
    assert_eq!(crate::ui::containers(0), "0 containers");
    assert_eq!(crate::ui::containers(1), "1 container");
    assert_eq!(crate::ui::containers(2), "2 containers");
    assert_eq!(crate::ui::sandboxes(1), "1 sandbox");
    assert_eq!(crate::ui::sandboxes(3), "3 sandboxes");
}

/// THE FOLDER WARNING IS NOT GIVEN FOR THE MAC'S SHARED FOLDERS, which are FUSE; an ordinary
/// directory, and a path that is not there, are not taken for one. The Mac's side is a field test.
#[test]
fn an_ordinary_directory_is_not_a_folder_of_the_mac() {
    assert!(!super::on_fuse(std::path::Path::new("/proc")));
    assert!(!super::on_fuse(std::path::Path::new("/no/such/path")));
}

/// The Mac's GPU line of `kern top` is whole at 80 columns, the address above all: it was cut.
#[test]
fn the_macs_gpu_lines_fit_eighty_columns() {
    for line in crate::gpu::MAC_GPU_USE {
        assert!("  GPU  ".len() + line.chars().count() <= 79, "{line}");
    }
    assert!(crate::gpu::MAC_GPU_USE[1].ends_with(" host.kern.internal"));
}
