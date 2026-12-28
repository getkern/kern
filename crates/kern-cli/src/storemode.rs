//! What kern keeps is its user's: its data directory, the volumes and the images are entered by no
//! other user of the computer.
//!
//! Every directory kern makes for them is made `0700` ([`mkdir`]), and [`close`], at the start of every command, puts right
//! one that lets others in, as an earlier kern's can. Two things are the user's choice and are left as they are: a
//! directory a `kern.toml` names (`data_dir`, `volumes_dir`), of which only what kern made in it is closed, and the folder
//! of a volume made with `--path`.

use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// What others may do with a directory: any of these bits lets another user in, or tells one what is in it.
const OF_OTHERS: u32 = 0o077;

/// Make `dir`, and what is missing above it, entered by its user alone.
///
/// # Errors
///
/// It could not be made.
pub(crate) fn mkdir(dir: &Path) -> io::Result<()> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
}

/// The directories that have to be closed, those that are not there included. The first of them hold all the others when
/// kern keeps its data in the default place: one question to the kernel for each command.
fn places() -> Vec<PathBuf> {
    let set = |key: &str| crate::config::dir_setting(key).is_some();
    let mut all = Vec::new();
    if let Some(data) = crate::keepbox::data_root() {
        if set("data_dir") {
            all.extend(
                ["boxes", "builds", "history", "logs", "scratch"]
                    .iter()
                    .map(|d| data.join(d)),
            );
        } else {
            all.push(data);
        }
    }
    // `images` IS KERN'S IN EVERY CASE; what is above it is, too, in the default place.
    if let Some(cache) = crate::kern_xdg_root("XDG_CACHE_HOME", ".cache") {
        if set("images_dir") || set("data_dir") {
            all.push(cache.join("images"));
        } else {
            all.push(cache);
        }
    }
    let volumes = crate::volume::volumes_dir();
    if set("volumes_dir") {
        // EACH VOLUME, and nothing else that is in the user's directory.
        if let Ok(each) = std::fs::read_dir(&volumes) {
            all.extend(
                each.flatten()
                    .map(|e| e.path())
                    .filter(|p| p.join("meta.json").is_file()),
            );
        }
    } else {
        all.push(volumes);
    }
    all
}

/// `dir`'s mode when it is a directory of this user's that others get into, `None` otherwise.
fn open(dir: &Path) -> Option<u32> {
    let m = std::fs::metadata(dir).ok()?;
    // SAFETY: geteuid has no preconditions.
    let mine = m.uid() == unsafe { libc::geteuid() };
    (m.is_dir() && mine && m.mode() & OF_OTHERS != 0).then(|| m.mode() & 0o7777)
}

/// Close what an earlier kern left open. What cannot be closed is not said here, where every command passes: `kern doctor`
/// says it, with why ([`still_open`]).
pub(crate) fn close() {
    for dir in places() {
        if open(&dir).is_some() {
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        }
    }
}

/// The directories that other users still get into, each with its mode.
pub(crate) fn still_open() -> Vec<(PathBuf, u32)> {
    places()
        .into_iter()
        .filter_map(|d| open(&d).map(|m| (d, m)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("kern-storemode-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("a scratch directory");
        d
    }

    fn mode(d: &Path) -> u32 {
        std::fs::metadata(d).expect("it is there").mode() & 0o7777
    }

    fn let_in(d: &Path) {
        std::fs::create_dir_all(d).expect("made");
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }

    #[test]
    fn a_directory_is_made_for_its_user_alone_and_so_is_what_was_missing_above_it() {
        let top = scratch("made");
        mkdir(&top.join("a/b")).expect("made");
        assert_eq!(
            (mode(&top.join("a")), mode(&top.join("a/b"))),
            (0o700, 0o700)
        );
        let _ = std::fs::remove_dir_all(top);
    }

    #[test]
    fn what_was_left_open_is_closed_and_what_is_in_it_keeps_its_modes() {
        let _env = crate::env_guard();
        let top = scratch("closed");
        let was =
            ["XDG_DATA_HOME", "XDG_CACHE_HOME", "KERN_CONFIG"].map(|k| (k, crate::global_env(k)));
        crate::set_global_env("XDG_DATA_HOME", top.join("data"));
        crate::set_global_env("XDG_CACHE_HOME", top.join("cache"));
        crate::set_global_env("KERN_CONFIG", top.join("none.toml"));
        let (data, cache) = (top.join("data/kern"), top.join("cache/kern"));
        for d in [&data, &cache, &data.join("volumes/v/data")] {
            let_in(d);
        }
        assert!(still_open().iter().any(|(d, m)| *d == data && *m == 0o755));
        close();
        assert_eq!(still_open(), []);
        assert_eq!((mode(&data), mode(&cache)), (0o700, 0o700));
        assert_eq!(
            mode(&data.join("volumes/v/data")),
            0o755,
            "what a box sees is unchanged"
        );
        assert_eq!(
            mode(&top.join("data")),
            mode(&top.join("cache")),
            "above kern's own nothing is touched"
        );
        for (k, v) in was {
            match v {
                Some(v) => crate::set_global_env(k, &v),
                None => crate::unset_global_env(k),
            }
        }
        let _ = std::fs::remove_dir_all(top);
    }

    #[test]
    fn of_a_directory_the_user_names_only_what_kern_made_is_closed() {
        let _env = crate::env_guard();
        let top = scratch("named");
        let (own, vols) = (top.join("own"), top.join("vols"));
        for d in [
            own.join("boxes"),
            own.join("mine"),
            vols.join("v/data"),
            vols.join("photos"),
        ] {
            let_in(&d);
        }
        for d in [&own, &vols, &vols.join("v")] {
            let_in(d);
        }
        std::fs::write(vols.join("v/meta.json"), "{}").expect("written");
        let toml = top.join("kern.toml");
        std::fs::write(
            &toml,
            format!("[kern]\ndata_dir = {own:?}\nvolumes_dir = {vols:?}\n"),
        )
        .expect("written");
        let was = crate::global_env("KERN_CONFIG");
        crate::set_global_env("KERN_CONFIG", &toml);
        close();
        match was {
            Some(v) => crate::set_global_env("KERN_CONFIG", &v),
            None => crate::unset_global_env("KERN_CONFIG"),
        }
        for (d, m) in [
            (own.join("boxes"), 0o700),
            (vols.join("v"), 0o700),
            (own.clone(), 0o755),
            (own.join("mine"), 0o755),
            (vols.clone(), 0o755),
            (vols.join("photos"), 0o755),
        ] {
            assert_eq!(mode(&d), m, "{}", d.display());
        }
        let _ = std::fs::remove_dir_all(top);
    }
}
