//! Who needs an image of the cache, asked before any part of it is removed.
//!
//! THE REGISTRY ALONE CANNOT SAY. MEASURED with 100 containers and removals running beside them: a
//! container of another runtime directory was in no list and lost its files to `kern gc --images`; a
//! tag rebuilt under a running container named the new content, so the old one, still that container's
//! root, went with the build or the next `kern gc`; and a container between its first line and its
//! registration was seen by nobody. So three things are read: the containers on their way up (their
//! name claim says the image), the registered and the kept ones, and what the kernel has mounted.

use std::collections::{HashMap, HashSet};
use std::path::Path;

/// What one look found. For a removal: [`InUse::read`] under [`crate::registry::hold_builds`], then
/// [`InUse::last_look`] for the containers that began since, whose lock is held until the names are gone.
#[derive(Default)]
pub(crate) struct InUse {
    /// Every name of an image somebody needs (its reference and its cache entry), and who: a running
    /// container first. The images a container's own is BUILT ON are here too: its files are in them.
    names: HashMap<String, Holder>,
    /// Starts and builds on their way.
    starting: bool,
    building: bool,
    /// One of those starts did not say its image, as an older kern's does not.
    nameless_start: bool,
    /// The names of `names` whose files are not seen under a mount yet: of the starts, of the builds, and
    /// of a container whose mounts could not be read.
    not_seen: HashSet<String>,
    /// The cache's directories (an image's, or `L/<key>`) under a live overlay mount.
    mounted: HashSet<String>,
    /// Of those that a container listed here has: when the oldest of them began, in ticks since boot.
    mounted_since: HashMap<String, u64>,
    /// Those of them a container this registry does not list has mounted.
    mounted_elsewhere: HashSet<String>,
    /// A registered container whose root is not mounted yet, or cannot be read.
    unseen: bool,
    /// The starts and the containers this look has counted: `(name, pid)`, 0 for a start.
    counted: HashSet<(String, i32)>,
}

/// Who holds an image.
#[derive(Clone)]
pub(crate) enum Holder {
    Running(String),
    Starting(String),
    Building,
    /// It has the files mounted and no name here says so: a container of another runtime directory,
    /// or one whose image was rebuilt on another base.
    Elsewhere,
    Kept(String),
}

impl Holder {
    /// `rmi -f` takes an image from a stopped container only.
    pub(crate) fn can_be_forced(&self) -> bool {
        matches!(self, Holder::Kept(_))
    }

    /// The words of `kern gc --images` for an image that stays.
    pub(crate) fn why_it_stays(&self) -> String {
        match self {
            Holder::Running(n) | Holder::Starting(n) | Holder::Kept(n) => {
                format!("container '{n}' uses it (`kern rm {n}` frees it)")
            }
            Holder::Building => "a build or a pull that is running uses it".into(),
            Holder::Elsewhere => {
                "a running container has its files (`kern ps` in its XDG_RUNTIME_DIR lists it)"
                    .into()
            }
        }
    }

    /// Who, and what to do about it.
    pub(crate) fn who_and_cure(&self) -> (String, String) {
        match self {
            Holder::Running(n) => (format!("running container {n}"), format!("`kern stop {n}`")),
            Holder::Starting(n) => (
                format!("starting container {n}"),
                format!("`kern stop {n}`"),
            ),
            Holder::Building => (
                "a build or a pull that is running".into(),
                "let it end, or stop it,".into(),
            ),
            Holder::Elsewhere => (
                "a running container (`kern ps` in its XDG_RUNTIME_DIR lists it)".into(),
                "`kern stop` it".into(),
            ),
            Holder::Kept(n) => (format!("container {n}"), format!("`kern rm {n}`")),
        }
    }
}

impl InUse {
    /// THE ORDER MATTERS: a start gives up its claim after it registers, and registers before it
    /// mounts, so claims, then registry, then mounts misses nobody.
    pub(crate) fn read(cache: &Path) -> InUse {
        let on_the_way = crate::registry::on_the_way(cache);
        let boxes = crate::registry::list();
        let (mounted, mounted_elsewhere) = mounted_from(cache, &boxes);
        let (mounted_since, no_mounts_read) = mounted_by(cache, &boxes);
        let unseen = boxes
            .iter()
            .any(|b| !b.orphaned && !b.image.is_empty() && !root_is_up(b.live_pid1()));
        let kept = crate::keepbox::list_matching(|_| true);
        let is_build = |n: &str| n.starts_with(crate::registry::BUILD_CLAIM);
        let mut used = InUse {
            starting: on_the_way.iter().any(|(n, _)| !is_build(n)),
            building: on_the_way.iter().any(|(n, _)| is_build(n)),
            nameless_start: on_the_way.iter().any(|(n, i)| !is_build(n) && i.is_empty()),
            mounted,
            mounted_elsewhere,
            mounted_since,
            unseen,
            counted: seen_now(&on_the_way, &boxes),
            ..InUse::default()
        };
        for b in &boxes {
            used.needs(cache, &b.image, &Holder::Running(b.name.clone()));
        }
        for image in no_mounts_read {
            used.no_mounts_of(cache, image);
        }
        // Not the build or pull that asks: it has mounted what it had to.
        let mine = std::process::id().to_string();
        for (n, images) in &on_the_way {
            if is_build(n) && n.trim_start_matches(|c: char| !c.is_ascii_digit()) == mine {
                continue;
            }
            let who = if is_build(n) {
                Holder::Building
            } else {
                Holder::Starting(n.clone())
            };
            for i in images {
                used.needs(cache, i, &who);
                used.no_mounts_of(cache, i);
            }
        }
        for k in &kept {
            used.needs(cache, &k.meta.image, &Holder::Kept(k.name.clone()));
        }
        used
    }

    /// Add what began since [`InUse::read`], and keep any other start out while the answer lives. A
    /// container that is new here has its image held; what it has mounted was not looked at, so
    /// [`InUse::nothing_moves`] is no longer true.
    pub(crate) fn last_look(&mut self, cache: &Path) -> Option<std::fs::File> {
        let hold = crate::registry::hold_starts();
        let on_the_way = crate::registry::on_the_way(cache);
        let boxes = crate::registry::list();
        if seen_now(&on_the_way, &boxes).is_subset(&self.counted) {
            return hold;
        }
        self.starting = true;
        for (n, images) in &on_the_way {
            for i in images {
                self.needs(cache, i, &Holder::Starting(n.clone()));
                self.no_mounts_of(cache, i);
            }
        }
        for b in &boxes {
            self.needs(cache, &b.image, &Holder::Running(b.name.clone()));
            // Those already counted had their mounts read.
            if !self.counted.contains(&(b.name.clone(), b.pid)) {
                self.no_mounts_of(cache, &b.image);
            }
        }
        hold
    }

    /// Whether [`InUse::holder`] names somebody by the image's name, without a read of the cache.
    pub(crate) fn is_named(&self, r: &str) -> bool {
        self.names.contains_key(&super::images::normalised_ref(r))
    }

    /// Whether those that name `r` are all stopped.
    pub(crate) fn only_stopped_have(&self, r: &str) -> bool {
        let who = self.names.get(&super::images::normalised_ref(r));
        who.is_none_or(Holder::can_be_forced)
    }

    /// `who` needs `image` and all it is built on. A name already here has its whole chain here.
    fn needs(&mut self, cache: &Path, image: &str, who: &Holder) {
        let mut next = (!image.is_empty()).then(|| image.to_string());
        while let Some(at) = next.take() {
            let name = super::images::normalised_ref(&at);
            if self
                .names
                .get(&name)
                .is_some_and(|h| !h.can_be_forced() || who.can_be_forced())
            {
                return;
            }
            self.names.insert(name, who.clone());
            // `rmi` takes an entry's own name in the cache too.
            self.names
                .insert(super::imagecache::cache_entry_for(cache, &at), who.clone());
            next = super::images::base_of(cache, &at);
        }
    }

    /// Somebody has `image`, and all it is built on, and its mounts do not say which copy of it.
    fn no_mounts_of(&mut self, cache: &Path, image: &str) {
        let mut next = (!image.is_empty()).then(|| image.to_string());
        while let Some(at) = next.take() {
            if !self
                .not_seen
                .insert(super::imagecache::cache_entry_for(cache, &at))
            {
                return;
            }
            next = super::images::base_of(cache, &at);
        }
    }

    /// Nothing at all has, or is about to have, an image of this cache.
    pub(crate) fn nobody(&self) -> bool {
        self.nothing_moves() && self.mounted.is_empty() && self.names.is_empty()
    }

    /// Every container is either mounted, so [`InUse::has_mounted`] knows its directories, or stopped.
    /// What no reference names any more (a replaced image, an orphaned layer) may go only then: a
    /// start has already read the names it is about to mount.
    pub(crate) fn nothing_moves(&self) -> bool {
        !self.starting && !self.building && !self.unseen
    }

    /// Whether a container has, or a start or a build is about to mount, what was the directory `name`
    /// (`<stem>` or `<stem>.diff`) until `aside_at` (ticks since boot), when it was replaced. Only those that
    /// name that image count: with any start counted, a computer where containers start all the time kept
    /// every replaced image.
    ///
    /// THE KERNEL NAMES THE PATH, and the new image is at the same one; the moment tells them apart. MEASURED
    /// without it: a service started again after each of five `kern load` of its tag used the newest, and
    /// `kern gc` kept the other five, 2 GB, for as long as it ran.
    pub(crate) fn may_have(&self, name: &str, aside_at: Option<u64>) -> bool {
        let stem = name.strip_suffix(".diff").unwrap_or(name);
        let here = self.mounted_since.get(name);
        self.nameless_start
            || self.not_seen.contains(stem)
            || self.mounted_elsewhere.contains(name)
            || match (here, aside_at) {
                (Some(&began), Some(aside)) => began <= aside,
                _ => self.has_mounted(name),
            }
    }

    /// Whether the directory `name` of the cache (`<stem>`, `<stem>.diff` or a layer key) is mounted.
    pub(crate) fn has_mounted(&self, name: &str) -> bool {
        self.mounted.contains(name)
    }

    /// Who needs the image `r`; one that cannot be forced before a stopped one.
    pub(crate) fn holder(&self, cache: &Path, r: &str) -> Option<Holder> {
        let named = self
            .names
            .get(&super::images::normalised_ref(r))
            .or_else(|| self.names.get(r));
        match named {
            Some(h) if !h.can_be_forced() => Some(h.clone()),
            _ if self.entry_is_mounted(cache, r) => Some(Holder::Elsewhere),
            h => h.cloned(),
        }
    }

    /// The entry's own directory; or its TOP layer (a lower one may be another image's too), in a
    /// container not listed here. For a listed one its image's name has answered: a second tag of that
    /// image has the same layers, and may go.
    fn entry_is_mounted(&self, cache: &Path, r: &str) -> bool {
        let stem = if super::imagecache::is_safe_stem(r) && cache.join(format!("{r}.ok")).exists() {
            r.to_string()
        } else {
            super::imagecache::cache_entry_for(cache, r)
        };
        self.has_mounted(&stem)
            || self.has_mounted(&format!("{stem}.diff"))
            || std::fs::read_to_string(cache.join(format!("{stem}.layers")))
                .ok()
                .and_then(|b| b.lines().skip(1).last().map(|k| k.trim().to_string()))
                .is_some_and(|top| self.mounted_elsewhere.contains(&top))
    }
}

fn seen_now(
    on_the_way: &[(String, Vec<String>)],
    boxes: &[crate::registry::Instance],
) -> HashSet<(String, i32)> {
    let starts = on_the_way.iter().map(|(n, _)| (n.clone(), 0));
    starts
        .chain(boxes.iter().map(|b| (b.name.clone(), b.pid)))
        .collect()
}

/// Whether the container's PID 1 stands on its own overlay root, so its lower directories show.
fn root_is_up(pid1: Option<i32>) -> bool {
    pid1.and_then(|p| std::fs::read_to_string(format!("/proc/{p}/mountinfo")).ok())
        .is_some_and(|info| {
            info.lines()
                .any(|l| l.split(' ').nth(4) == Some("/") && l.contains(" - overlay "))
        })
}

/// What the containers `listed` have mounted of `cache`, by the mounts of each one's PID 1: every directory
/// with the start of the oldest container that has it, and the images of those whose mounts name none.
///
/// The start is the SUPERVISOR'S, which is there before the mounts; 0, older than any copy, when it is not
/// known.
fn mounted_by<'a>(
    cache: &Path,
    listed: &'a [crate::registry::Instance],
) -> (HashMap<String, u64>, Vec<&'a str>) {
    let (mut since, mut not_read) = (HashMap::new(), Vec::new());
    let cache = std::fs::canonicalize(cache).unwrap_or_else(|_| cache.to_path_buf());
    for b in listed {
        let mut found = HashSet::new();
        if let Some(info) = b
            .live_pid1()
            .and_then(|p| std::fs::read_to_string(format!("/proc/{p}/mountinfo")).ok())
        {
            lowers_in(&info, &cache, &mut found);
        }
        if found.is_empty() && !b.image.is_empty() {
            not_read.push(b.image.as_str());
        }
        let began = b.starttime.min(b.pid1_starttime);
        for dir in found {
            since
                .entry(dir)
                .and_modify(|s: &mut u64| *s = began.min(*s))
                .or_insert(began);
        }
    }
    (since, not_read)
}

/// The names of `cache`'s directories that are a lower of an overlay mounted anywhere this user can
/// see, and which of them in a container that is not one of `listed`. One `readlink` per process, one
/// read per mount namespace that is not this process's own.
fn mounted_from(
    cache: &Path,
    listed: &[crate::registry::Instance],
) -> (HashSet<String>, HashSet<String>) {
    let (mut found, mut elsewhere) = (HashSet::new(), HashSet::new());
    let (Ok(cache), Ok(procs)) = (std::fs::canonicalize(cache), std::fs::read_dir("/proc")) else {
        return (found, elsewhere);
    };
    let here: HashSet<std::path::PathBuf> = listed
        .iter()
        .filter_map(|b| std::fs::read_link(format!("/proc/{}/ns/mnt", b.live_pid1()?)).ok())
        .collect();
    let mut seen: HashSet<std::path::PathBuf> = std::fs::read_link("/proc/self/ns/mnt")
        .into_iter()
        .collect();
    for p in procs.flatten() {
        if !p.file_name().as_encoded_bytes()[0].is_ascii_digit() {
            continue;
        }
        let Ok(ns) = std::fs::read_link(p.path().join("ns/mnt")) else {
            continue; // another user's, or gone
        };
        if seen.contains(&ns) {
            continue;
        }
        // Marked as read only once it was: a process that ends in between leaves it to the next.
        if let Ok(info) = std::fs::read_to_string(p.path().join("mountinfo")) {
            lowers_in(&info, &cache, &mut found);
            if !here.contains(&ns) {
                lowers_in(&info, &cache, &mut elsewhere);
            }
            seen.insert(ns);
        }
    }
    (found, elsewhere)
}

/// The last name of every lower directory of `mountinfo` that is in `cache` or in its `L/`.
fn lowers_in(mountinfo: &str, cache: &Path, found: &mut HashSet<String>) {
    for line in mountinfo.lines() {
        let Some((_, options)) = line.split_once(" - overlay ") else {
            continue;
        };
        for lower in options
            .split(',')
            .filter_map(|o| {
                o.strip_prefix("lowerdir=")
                    .or_else(|| o.strip_prefix("lowerdir+="))
            })
            .flat_map(|l| split_lowers(&unescape(l)))
        {
            let lower = Path::new(&lower);
            let (Some(dir), Some(name)) = (lower.parent(), lower.file_name()) else {
                continue;
            };
            let dir = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
            if dir == cache || dir == cache.join("L") {
                found.insert(name.to_string_lossy().into_owned());
            }
        }
    }
}

/// `lowerdir=` split at its colons, with `\:` and `\\` read as the characters they stand for.
fn split_lowers(l: &str) -> Vec<String> {
    let (mut out, mut one, mut chars) = (Vec::new(), String::new(), l.chars());
    while let Some(c) = chars.next() {
        match c {
            '\\' => one.extend(chars.next()),
            ':' => out.push(std::mem::take(&mut one)),
            c => one.push(c),
        }
    }
    out.push(one);
    out
}

/// The kernel's `\040` spelling of a character that would break a `mountinfo` line.
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let (mut out, mut i) = (Vec::with_capacity(b.len()), 0);
    while i < b.len() {
        let octal = (b[i] == b'\\')
            .then(|| s.get(i + 1..i + 4))
            .flatten()
            .and_then(|o| u8::from_str_radix(o, 8).ok());
        match octal {
            Some(c) => {
                out.push(c);
                i += 4;
            }
            None => {
                out.push(b[i]);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_lower_directories_of_a_mount_are_read_as_the_kernel_writes_them() {
        let tmp = std::env::temp_dir().join(format!("kern im:use-{}", std::process::id()));
        std::fs::create_dir_all(tmp.join("L")).unwrap();
        let cache = std::fs::canonicalize(&tmp).unwrap();
        // The option's own `\:` for a colon, then mountinfo's octal for the backslash and the space.
        let p = cache
            .to_string_lossy()
            .replace(':', "\\:")
            .replace('\\', "\\134")
            .replace(' ', "\\040");
        let info = format!(
            "1 2 0:3 / / rw - overlay overlay rw,lowerdir={p}/L/0123:{p}/base-1,upperdir=/u,workdir=/w\n\
             4 5 0:6 / /x rw - overlay overlay rw,lowerdir=/elsewhere/other-2,upperdir=/u\n\
             7 8 0:9 / /y rw - tmpfs tmpfs rw\n"
        );
        let mut found = HashSet::new();
        lowers_in(&info, &cache, &mut found);
        std::fs::remove_dir_all(&tmp).unwrap();
        let mut found: Vec<_> = found.into_iter().collect();
        found.sort();
        assert_eq!(found, ["0123", "base-1"]);
    }

    #[test]
    fn a_start_and_a_build_hold_their_images_and_stop_every_sweep() {
        let cache = Path::new("/nonexistent");
        let mut used = InUse {
            starting: true,
            building: true,
            ..InUse::default()
        };
        used.needs(cache, "app:1", &Holder::Starting("web".into()));
        used.no_mounts_of(cache, "app:1");
        used.needs(cache, "base:1", &Holder::Building);
        used.needs(cache, "db:1", &Holder::Kept("old".into()));
        assert!(matches!(used.holder(cache, "app:1"), Some(Holder::Starting(n)) if n == "web"));
        assert!(matches!(
            used.holder(cache, "base:1"),
            Some(Holder::Building)
        ));
        assert!(matches!(used.holder(cache, "db:1"), Some(h) if h.can_be_forced()));
        assert!(used.holder(cache, "free:1").is_none());
        assert!(!used.nothing_moves() && !used.nobody());
        // What an image was before it was replaced waits for those that name it, not for every start.
        let entry = |r| super::super::imagecache::cache_entry_for(cache, r);
        assert!(
            used.may_have(&entry("app:1"), Some(1))
                && used.may_have(&format!("{}.diff", entry("app:1")), Some(1))
        );
        assert!(!used.may_have(&entry("free:1"), None) && !used.may_have(&entry("db:1"), None));
        used.nameless_start = true;
        assert!(used.may_have(&entry("free:1"), Some(1)));
        assert!(InUse::default().nobody());
    }

    #[test]
    fn a_replaced_copy_is_only_of_the_containers_that_began_before_it_was_moved() {
        let mut used = InUse::default();
        used.mounted.insert("app-1".into());
        used.mounted_since.insert("app-1".into(), 500);
        // Moved at 400: the container found the new one. In the same tick, later, or nobody knows: it may.
        assert!(!used.may_have("app-1", Some(400)));
        assert!(used.may_have("app-1", Some(500)) && used.may_have("app-1", Some(600)));
        assert!(used.may_have("app-1", None));
        // One of another runtime directory is not dated here.
        used.mounted_elsewhere.insert("app-1".into());
        assert!(used.may_have("app-1", Some(400)));
        // A start of the runtime directory has not mounted yet, beside a container that has.
        used.mounted_elsewhere.clear();
        used.not_seen.insert("app-1".into());
        assert!(used.may_have("app-1", Some(400)) && used.may_have("app-1.diff", Some(400)));
    }
}
