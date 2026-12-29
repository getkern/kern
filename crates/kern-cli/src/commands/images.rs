//! Image verbs: `pull`, `push`, `images`, `image rm`, `search`, `save`, `load`, `tag`, `commit`.
//!
//! Everything that moves an image between a registry, the local layer cache and a tarball. Split out
//! of `commands/mod.rs` for size, not for boundary: the parent still owns the box lifecycle these
//! verbs feed, so any helper BOTH sides call stays there and this module reaches it through
//! `use super::*` - the dependency runs child to parent, never back.

use super::*;

/// Render one cached image through an `images --format` template.
///
/// THE FIELDS THE CACHE HOLDS AND NO OTHERS. Docker's table has `{{.Repository}}`, `{{.Tag}}`,
/// `{{.ID}}`, `{{.Size}}` and `{{.CreatedSince}}`, and kern's cache has a reference, a byte size
/// and a pull time; there is no image ID here and no creation date, only the moment this machine
/// fetched it. An unknown token is REFUSED rather than rendered empty, the same rule `ps --format`
/// and `inspect --format` follow, because a template silently producing blank columns is a listing
/// a script reads as "these images have no tag".
///
/// `{{.Repository}}` and `{{.Tag}}` SPLIT THE REFERENCE at the last colon, and only when what
/// follows carries no `/`: `localhost:5000/app` is a host and a path, not a repository and a tag,
/// and splitting it there would name a repository that does not exist. A reference with no tag
/// renders `latest`, which is the tag it resolves to.
fn render_image_format(tmpl: &str, e: &ImageEntry, digest: Option<&str>) -> Result<String, Error> {
    let (repo, tag) = match e.name.rsplit_once(':') {
        Some((r, t)) if !t.contains('/') => (r, t),
        _ => (e.name.as_str(), "latest"),
    };
    let mut out = String::with_capacity(tmpl.len());
    let mut rest = tmpl;
    while let Some(open) = rest.find("{{") {
        out.push_str(&rest[..open]);
        let after = &rest[open + 2..];
        let close = after
            .find("}}")
            .ok_or(Error::Usage("images --format: unterminated `{{`"))?;
        match after[..close].trim() {
            ".Repository" => out.push_str(&crate::ui::scrub(repo)),
            ".Tag" => out.push_str(&crate::ui::scrub(tag)),
            // `.ID` RENDERS THE REFERENCE, AND THAT IS NOT AN IDENTITY. Docker's ID is a content
            // digest, so two tags of one image share it and a script can deduplicate by it; kern's
            // cache is keyed by reference, so the same image under two tags yields two different
            // values here. Kept because a template carrying `{{.ID}}` should print something
            // rather than fail, and NAMED in the unsupported-token message below, which used to
            // say the cache holds no image ID while this line was handing one out.
            ".Reference" | ".ID" | ".Id" => out.push_str(&crate::ui::scrub(&e.name)),
            ".Size" => out.push_str(&kern_common::fmt_bytes(e.size)),
            ".Dangling" => out.push_str(&e.dangling.to_string()),
            // Docker's `{{.Platform}}`: `os/arch`, this machine's for a host entry.
            ".Platform" => match &e.platform {
                Some(pl) => out.push_str(pl),
                None => {
                    let h = kern_oci::Platform::host();
                    out.push_str(&format!("{}/{}", h.os, h.arch));
                }
            },
            // The repository digest recorded at the pull, `<none>` as Docker prints a missing one.
            ".Digest" => out.push_str(digest.unwrap_or("<none>")),
            _ => {
                return Err(Error::Usage(
                    "images --format: unsupported token (supported: {{.Repository}} {{.Tag}} \
                     {{.Reference}} {{.Size}} {{.Dangling}} {{.Digest}}; {{.ID}} is accepted and renders the \
                     REFERENCE, not a content digest, so two tags of one image differ there. kern \
                     keeps no creation date, only when this machine pulled it - use --json)",
                ))
            }
        }
        rest = &after[close + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

/// Does cached image `r` (with its dangling flag) pass every `--filter`?
///
/// `reference=` is a GLOB on the reference as `kern images` prints it, with `*` standing for any run
/// of characters - Docker's own shape (`alpine*`, `*/app:1.0`). A pattern with no `*` is an exact
/// match, which is what someone typing a bare name means. `dangling=` is the cache's own health
/// flag, already computed by `image_stat`, so the filter and the listing cannot disagree about it.
fn image_matches(e: &ImageEntry, filters: &[(String, String)], pivot: Option<&ImageEntry>) -> bool {
    let (reference, dangling) = (e.name.as_str(), e.dangling);
    filters.iter().all(|(k, v)| match k.as_str() {
        "dangling" => (v == "true") == dangling,
        // `label=k=v` matches an exact pair, `label=k` the key whatever its value - the two forms
        // Docker supports and the two `ps --filter label=` already implements, so one rule is
        // spelled once for boxes and once for images rather than twice differently.
        //
        // THE SIDECAR IS READ HERE AND NOT IN THE LISTING, which is where it was first put. The
        // listing is what `kern top` refreshes every second, so an eager read cost one
        // `read_to_string` per cached image per FRAME - MEASURED at 313 images on this host - to
        // serve a filter almost no invocation asks for. Read from the filter, it costs nothing until
        // somebody writes `label=`, and then once per image.
        //
        // An image cached before labels were recorded has none, which is indistinguishable from an
        // image that declares none: both are "no match", and neither is claimed to be anything else.
        "label" => {
            read_image_config(&cache_dir().join(format!("{}.image", sanitize_ref(reference))))
                .labels
                .iter()
                .any(|l| {
                    l == v
                        || (!v.contains('=')
                            && l.split_once('=').map(|(k, _)| k) == Some(v.as_str()))
                })
        }
        // `before=<ref>` / `since=<ref>` are RELATIVE TO ANOTHER IMAGE, which is what makes them
        // usable in a cleanup script: "everything I cached before this one". An unknown ref matches
        // NOTHING rather than everything - the conservative direction for a filter that usually
        // precedes an `rmi`.
        //
        // THE PIVOT IS RESOLVED ONCE, BY THE CALLER, and handed in. It used to be looked up inside
        // this predicate, which runs per image: a linear scan per entry over the same list, which is
        // quadratic in the size of the cache. MEASURED at 313 images it is invisible (about 98 000
        // string comparisons), which is exactly why it would have stayed - the shape is wrong before
        // it is slow, and the fix is also the smaller code.
        //
        // The clock is the `.ok` sentinel's mtime, the same value `kern images` prints as PULLED, so
        // the filter and the column can never disagree about which image is older.
        "before" | "since" => match pivot {
            None => false,
            Some(p) if k == "before" => e.pulled < p.pulled,
            Some(p) => e.pulled > p.pulled,
        },
        // A PATTERN WITH NO TAG MATCHES ANY TAG. `--filter reference=alpine` returning nothing while
        // `kern images` lists three `alpine:` lines is the kind of answer that makes a reader
        // distrust the whole listing. A pattern that names a tag (`alpine:3.19`, `*:latest`) is
        // matched whole, so the shorthand adds reach without taking any precision away.
        //
        // STATED AS KERN'S RULE, not as Docker's: this was not put to a daemon, and the reference
        // filter's exact behaviour there is not something this repository has measured.
        "reference" => {
            let tagged = v.rsplit_once(':').is_some_and(|(_, t)| !t.contains('/'));
            glob_match(v, reference) || (!tagged && glob_match(&format!("{v}:*"), reference))
        }
        _ => false, // keys are validated at parse time; fail closed anyway
    })
}

/// `*` matches any run of characters, everything else is literal. Iterative, so a pattern of many
/// stars cannot recurse: the cursor only ever moves forward through the subject, and each star
/// records the position to resume from if the literal after it fails to match here.
fn glob_match(pattern: &str, subject: &str) -> bool {
    let (p, s) = (pattern.as_bytes(), subject.as_bytes());
    let (mut pi, mut si) = (0usize, 0usize);
    let (mut star, mut resume) = (None, 0usize);
    while si < s.len() {
        if pi < p.len() && (p[pi] == s[si]) {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            resume = si;
            pi += 1;
        } else if let Some(st) = star {
            // Backtrack: the star swallows one more character and the literal is tried again.
            pi = st + 1;
            resume += 1;
            si = resume;
        } else {
            return false;
        }
    }
    // Trailing stars match the empty remainder.
    p[pi..].iter().all(|c| *c == b'*')
}

/// The half-sentence both surfaces say about the same bytes: "N entr(y|ies) (SIZE) that no image
/// claims". Shared because the two wordings around it are deliberately different and the CLAIM inside
/// them must not be: these two surfaces drifted apart once already, which is what the census was
/// added to fix, and the plural rule and the byte formatting were the parts written twice.
fn unclaimed_clause(entries: usize, bytes: u64) -> String {
    format!(
        "{entries} {} ({}) that no image claims",
        if entries == 1 { "entry" } else { "entries" },
        kern_common::fmt_bytes(bytes)
    )
}

/// What a cache directory still holds when nothing in it can be LISTED: how many top-level entries
/// no image claims, and the bytes under them.
///
/// A PURE FUNCTION OF A DIRECTORY, so the count can be driven by a test instead of being asserted
/// against the one cache this machine happens to have. Built inline first, which is exactly the shape
/// this codebase has been bitten by: a verdict assembled inside its own caller is not drivable, so it
/// is not covered, and the arithmetic below was wrong on its first reading.
///
/// KERN'S OWN BOOKKEEPING IS NOT AN ENTRY. `<ref>.lock` (zero bytes, one per reference the cache has
/// ever served) and `<ref>.size` (a cached figure, written by LISTING the image - measured while
/// testing this) are kern's, not leftovers a reader should go looking for. Counting them made the
/// note say "2 entries" over a single leftover image directory. Measured on a synthetic wreck: 2
/// before, 1 after, with the byte figure unchanged, because neither file holds bytes worth
/// reclaiming. `.ok` and `.image` are deliberately NOT excluded: when those exist the entry is
/// listable and this function is not reached.
fn orphan_cache_census(root: &std::path::Path) -> (usize, u64) {
    let mut bytes = 0u64;
    let mut entries = 0usize;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in rd.flatten() {
            if dir == root {
                // kern's own bookkeeping, read from the ONE list that owns it, so the next sidecar
                // cannot be added to the remover and forgotten here - which is how `.lock` and then
                // `.size` each got counted as a leftover a reader should go looking for.
                let name = e.file_name();
                let name = name.as_encoded_bytes();
                if super::imagecache::CACHE_SIDECARS
                    .iter()
                    .any(|sfx| name.ends_with(sfx.as_bytes()))
                {
                    continue;
                }
                entries += 1;
            }
            match e.metadata() {
                Ok(m) if m.is_dir() => stack.push(e.path()),
                Ok(m) => bytes += m.len(),
                Err(_) => {}
            }
        }
    }
    (entries, bytes)
}

/// The sentence `kern rmi` adds to "no such image" when the cache holds bytes that no name can
/// remove, and the empty string otherwise.
///
/// ONLY WHEN THE CACHE LISTS NOTHING, which is [`orphan_cache_census`]'s own premise rather than a
/// detail: "entries that no image claims" is true of everything in the directory exactly when
/// nothing in it can be listed. My own negative control caught the first version doing it
/// unconditionally - against a healthy cache it reported `187 entries (6.5G) that no image claims`
/// about 187 perfectly good images, because the count is of the DIRECTORY and the claim is about the
/// INDEX. A cache that does list images needs per-image accounting to answer the same question, and
/// that is `kern gc`'s job, not this error's.
///
/// WHY `rmi` SAYS IT AT ALL. Its own error sends the reader to `kern images`, which since this round
/// explains a cache whose index a partial delete removed. The two surfaces then disagreed about one
/// cache: the listing named the leftover bytes and `kern rmi` still answered only "no such image".
/// Reported by an independent host.
fn unclaimed_cache_note(cache: &std::path::Path) -> String {
    // `Detail::Skip` is "a single `read_dir` and nothing else", and `total` counts the same stems
    // `Read` would turn into rows, so this is the identical predicate without sizing the whole cache:
    // `Read` opens every layer sidecar (889 of them on a 316-image cache, per its own docstring) to
    // answer a question that needs none of them. This is an error path, so the cost bought nothing.
    if image_entries_in(cache, crate::listing::Detail::Skip)
        .0
        .total
        != 0
    {
        return String::new();
    }
    let (orphans, bytes) = orphan_cache_census(cache);
    if orphans == 0 {
        return String::new();
    }
    format!(
        ". That cache also holds {}, which no name can remove: `kern gc --images` reclaims them",
        unclaimed_clause(orphans, bytes)
    )
}

/// The repository digest recorded at the pull of cached image `name`, `None` when it has none (a
/// build, a commit, a load, or a pull from before it was recorded).
pub(crate) fn repo_digest_of(name: &str) -> Option<String> {
    read_image_config(&cache_dir().join(format!("{}.image", sanitize_ref(name)))).repo_digest
}

/// `kern image history <image>`: the steps the image was made of, newest first, as `docker history`
/// lists them. From the image's own record: a pulled or loaded image's config `history` (with each
/// layer's COMPRESSED size from the manifest, the bytes a pull downloads: kern unpacks the layers
/// into one tree, so a layer's unpacked size is not known), a built image's Dockerfile steps over
/// its base's, a commit's one step. Where kern has no size it prints `-`, not a number; an image
/// that declares no history (or was pulled before kern kept it) says so instead of an empty table.
pub fn image_history(name: &str, json: bool, no_trunc: bool, quiet: bool) -> Result<(), Error> {
    let cache = cache_dir();
    // `--platform`: that platform's entry, by the rule the pull uses.
    let safe = super::imagecache::cache_entry_for(&cache, name);
    if !image_present(&cache, &safe) {
        return Err(Error::NotRunning(format!(
            "no image '{name}' in the local cache: `kern images` lists them and `kern pull {name}` fetches one"
        )));
    }
    let cfg = read_image_config(&cache.join(format!("{safe}.image")));
    let steps: Vec<&kern_oci::HistoryEntry> = cfg.history.iter().rev().collect();
    let created = |h: &kern_oci::HistoryEntry| {
        h.created
            .as_deref()
            .and_then(boxlog::parse_rfc3339)
            .map(|n| n / 1_000_000_000)
    };
    if json {
        let rows: Vec<String> = steps
            .iter()
            .map(|h| {
                format!(
                    "{{\"Created\":{},\"CreatedBy\":{},\"Comment\":{},\"EmptyLayer\":{},\"CompressedSize\":{}}}",
                    created(h).map_or_else(|| "null".to_string(), |c| c.to_string()),
                    json_str(&h.created_by),
                    json_str(h.comment.as_deref().unwrap_or_default()),
                    h.empty_layer,
                    match (h.empty_layer, h.layer_size) {
                        (true, _) => "0".to_string(),
                        (false, Some(n)) => n.to_string(),
                        (false, None) => "null".to_string(),
                    },
                )
            })
            .collect();
        println!("[{}]", rows.join(","));
        return Ok(());
    }
    if steps.is_empty() {
        eprintln!(
            "kern: image '{name}' declares no history (an image pulled before kern 0.61.0 has \
             none recorded: `kern pull {name}` records it)"
        );
        return Ok(());
    }
    if quiet {
        // Docker prints each step's image id, `<missing>` for all but the top; kern has one id per
        // image, so the one line is the image's own.
        println!("{name}");
        return Ok(());
    }
    let now = crate::registry::now_unix();
    let rows: Vec<[String; 4]> = steps
        .iter()
        .map(|h| {
            let when = created(h).map_or_else(
                || "-".to_string(),
                |c| format!("{} ago", human_duration(now.saturating_sub(c))),
            );
            // Docker's `/bin/sh -c #(nop) ` before a metadata step says nothing a reader needs.
            let by = h
                .created_by
                .strip_prefix("/bin/sh -c #(nop) ")
                .unwrap_or(&h.created_by)
                .trim();
            let by = if no_trunc {
                crate::ui::scrub(by)
            } else {
                truncate(by, 45)
            };
            let size = match (h.empty_layer, h.layer_size) {
                (true, _) => "0B".to_string(),
                (false, Some(n)) => human_bytes(n),
                (false, None) => "-".to_string(),
            };
            let comment = crate::ui::scrub(h.comment.as_deref().unwrap_or_default());
            [when, by, size, comment]
        })
        .collect();
    // Each column as wide as its widest cell, as Docker's tabwriter sizes them.
    let head = ["CREATED", "CREATED BY", "COMPRESSED", "COMMENT"];
    let width = |c: usize| {
        rows.iter()
            .map(|r| r[c].chars().count())
            .chain([head[c].len()])
            .max()
            .unwrap_or(0)
    };
    let (w0, w1, w2) = (width(0), width(1), width(2));
    for r in std::iter::once(head.map(str::to_string)).chain(rows) {
        println!("{:<w0$}   {:<w1$}   {:<w2$}   {}", r[0], r[1], r[2], r[3]);
    }
    Ok(())
}

pub fn images(
    json: bool,
    digests: bool,
    filters: &[(String, String)],
    format: Option<&str>,
) -> Result<(), Error> {
    // FILTERED ONCE, BEFORE EITHER RENDERER, so the human table and `--json` describe the same set
    // by construction - the property a script comparing the two would otherwise take on trust.
    let (listing, cache_bytes) = image_entries_in(&cache_dir(), crate::listing::Detail::Read);
    let all = listing.records;
    let cache_empty = all.is_empty();
    // FILTERED AGAINST THE WHOLE LISTING, because `before=`/`since=` name another image and have to
    // find it: filtering a list with a predicate that reads the same list means the pivot is
    // resolved from the UNFILTERED set, which is the only way `before=X` can work when `X` itself
    // does not match the other filters.
    // Resolved ONCE, before the filter loop, from the UNFILTERED listing - the pivot of a
    // `before=`/`since=` is another image, and it need not itself match the other filters.
    let pivot = filters
        .iter()
        .find(|(k, _)| k == "before" || k == "since")
        .and_then(|(_, v)| {
            let want = kern_oci::normalize_ref(v);
            all.iter().find(|r| r.name == *v || r.name == want)
        });
    let rows: Vec<_> = all
        .iter()
        .filter(|e| image_matches(e, filters, pivot))
        .map(|e| ImageEntry {
            name: e.name.clone(),
            size: e.size,
            pulled: e.pulled,
            dangling: e.dangling,
            platform: e.platform.clone(),
            stem: e.stem.clone(),
        })
        .collect();

    // `--format T` BEFORE either renderer, because it answers a different question from both: the
    // table is for a reader and `--json` is a document, while this is one line per image in the
    // caller's own shape. An empty result prints NOTHING here rather than the table's "no images"
    // sentence: a caller piping this into a loop must get zero lines, not one line of prose it
    // would then try to parse as an image name.
    // THE DIGEST IS READ ONLY WHEN IT IS ASKED FOR: it lives in each image's sidecar, and a sidecar
    // read per image is what the listing must not pay for output that does not show it (see the
    // `label=` filter below). MEASURED: 0.44 ms more per `images --json` over 85 images, which
    // every caller of the JSON paid, kern's Docker API on each image inspect included. `--digests`
    // asks for it (the column, and `repo_digest` in `--json`), and so does a template naming it.
    let want_digest = digests || format.is_some_and(|t| t.contains(".Digest"));
    let digest_of: Vec<Option<String>> = rows
        .iter()
        .map(|e| want_digest.then(|| repo_digest_of(&e.name)).flatten())
        .collect();
    if let Some(tmpl) = format {
        for (e, d) in rows.iter().zip(&digest_of) {
            println!("{}", render_image_format(tmpl, e, d.as_deref())?);
        }
        return Ok(());
    }
    if json {
        let rows_d: Vec<(&ImageEntry, &Option<String>)> = rows.iter().zip(&digest_of).collect();
        let out = kern_common::json_array(&rows_d, |(e, d)| {
            // `repo_digest` with `--digests` only, `null` where none was recorded: absent, it was
            // not read, which is not the same as there being none.
            let digest = if digests {
                format!(
                    ",\"repo_digest\":{}",
                    d.as_deref().map_or_else(|| "null".to_string(), json_str)
                )
            } else {
                String::new()
            };
            // `platform` only on an entry for another platform: absent is this machine's.
            let platform = e
                .platform
                .as_deref()
                .map_or_else(String::new, |p| format!(",\"platform\":{}", json_str(p)));
            format!(
                "{{\"image\":{},\"size_bytes\":{},\"pulled\":{},\"dangling\":{}{digest}{platform},\"cache\":{}}}",
                json_str(&e.name),
                e.size,
                e.pulled,
                e.dangling,
                json_str(&e.stem)
            )
        });
        println!("{out}");
    } else if rows.is_empty() {
        // AN EMPTY CACHE AND AN EMPTY FILTER RESULT ARE DIFFERENT NEWS. "nothing is cached, pull
        // one" is wrong and misleading in front of a cache holding three hundred images that simply
        // do not match `dangling=true` - it sends the reader to pull something they already have.
        if cache_empty {
            println!("no images cached yet - pull one with `kern pull <image>` (or `kern box <name> --image <image>`)");
            // AND WHETHER THAT SENTENCE IS THE WHOLE TRUTH, which it was not once. A field report
            // ran `rm -rf` over the cache to free space: the removal took everything it could and
            // stopped at the files a uid-mapped extraction had left owned by a subordinate uid, so
            // the index was gone and megabytes were not. Then `kern images` said "no images cached
            // yet" with 5.2 MB on disk, and `kern rmi` - whose own error sends the reader HERE -
            // said "no such image". Three true sentences that compose into a false one, and the
            // reader concluded the files were not kern's.
            //
            // MEASURED IN THIS BRANCH, THE ONLY PATH THAT PAYS FOR IT. The walk runs when there is
            // nothing to list, which is the rare case; a normal cache returns above this line and
            // costs nothing. `gc --images` is named because it is the tool that reclaims exactly
            // this, and it does: measured, 5.1M freed on the wreck above.
            let root = cache_dir();
            let (entries, bytes) = orphan_cache_census(&root);
            if entries > 0 {
                println!(
                    "note: {} holds {} - a partial delete, or a kern that was killed mid-pull. \
                     `kern gc --images` reclaims the cache",
                    root.display(),
                    unclaimed_clause(entries, bytes)
                );
            }
        } else {
            let what: Vec<String> = filters.iter().map(|(k, v)| format!("{k}={v}")).collect();
            println!("no cached image matches {}", what.join(" "));
        }
    } else {
        let p = crate::ui::Palette::detect();
        // `--digests` adds Docker's DIGEST column, `<none>` where none was recorded.
        let digest_head = if digests {
            format!("{:<71} ", "DIGEST")
        } else {
            String::new()
        };
        println!(
            "{d}{:<30} {digest_head}{:>9}  PULLED{z}",
            "REPOSITORY",
            "SIZE",
            d = p.d,
            z = p.z
        );
        let now = registry::now_unix();
        let mut dangling = 0usize;
        for (e, d) in rows.iter().zip(&digest_of) {
            // `truncate` also strips escapes - the `.ok` sentinel content is untrusted.
            // Another platform's entry says which, after the reference: three `alpine:3.20` rows
            // for three platforms read as one image listed three times.
            let shown = match &e.platform {
                Some(pl) => format!("{} ({pl})", e.name),
                None => e.name.clone(),
            };
            let repo = format!("{}{}{:<30}{}", p.b, p.c, truncate(&shown, 30), p.z);
            let digest = if digests {
                format!("{:<71} ", d.as_deref().unwrap_or("<none>"))
            } else {
                String::new()
            };
            // A dangling image shows an explicit `dangling` (yellow), never a `0 B` that reads as "empty".
            let size = if e.dangling {
                dangling += 1;
                format!("{}{:>9}{}", p.y, "dangling", p.z)
            } else {
                format!("{:>9}", human_bytes(e.size))
            };
            println!(
                "{repo} {digest}{size}  {}",
                fmt_age(now.saturating_sub(e.pulled))
            );
        }
        if dangling > 0 {
            // `kern rmi <image>` and nothing else. This line used to offer `kern gc` as an
            // alternative and `kern gc` does not touch a dangling entry: it prunes, sweeps orphaned
            // build layers and box scratch, removes retired `--pull always` dirs and stale wait
            // records, and leaves the image list exactly as it found it. Verified on a real
            // dangling `ubuntu:latest`: it survived `gc` and went on the first `rmi`.
            //
            // Naming a command that does not work is worse here than naming none, because of what
            // the reader reaches for next: `kern gc --images` is not a bigger version of the same
            // reclaim, it calls `remove_tree_forced` on the whole cache. Someone chasing one broken
            // entry down that path deletes every image they have.
            println!(
                "{d}{dangling} dangling (missing layers) - reclaim with {z}{c}kern rmi <image>{z}",
                d = p.d,
                z = p.z,
                c = p.c
            );
        }
        // THE LINE THAT WAS MISSING. Every row carried a size and nothing said what they came to,
        // so a cache reaching 107 GB over 1680 images was discovered by `df` at 99% rather than by
        // kern. It is NOT the column added up: `L/` is shared, so the sum of the rows exceeds what
        // the cache can hold. This is each layer once, which is the number that can be checked.
        //
        // The count is of the ROWS ON SCREEN and the bytes are of EVERY image, so a filtered
        // listing says both rather than implying the filter's own total, which cannot be computed
        // here without re-reading every manifest a filter excluded.
        //
        // It says nothing about the cache DIRECTORY, deliberately: that also holds `V/`, sparse
        // `.ext4` files no image references, 417 MB of the 3379 measured here.
        let shown = if rows.len() == all.len() {
            format!(
                "{} image{}",
                all.len(),
                if all.len() == 1 { "" } else { "s" }
            )
        } else {
            format!("{} of {} images; all {}", rows.len(), all.len(), all.len())
        };
        println!(
            "{d}{shown}, {} (a layer shared by several is counted once){z}",
            human_bytes(cache_bytes),
            d = p.d,
            z = p.z
        );
        let cache = cache_dir();
        if rows.iter().any(|e| built_on(&cache, &e.stem).is_some()) {
            println!(
                "{d}the SIZE of a built image is what it adds to its base{z}",
                d = p.d,
                z = p.z
            );
        }
    }
    Ok(())
}

/// `kern rmi <image>...` - remove one or more cached images by ref (or sanitized stem). Per-image
/// feedback: what it freed on success; any unknown ref is collected and the command FAILS (non-zero
/// exit, one error listing them) so `kern rmi x && …` can't proceed on a no-op - matching `docker rmi`.
pub fn image_rm(refs: &[String]) -> Result<(), Error> {
    image_rm_with(refs, false)
}

/// The reference as a box records it: a name without a tag or digest is `:latest`, as `pull` reads it.
fn normalised_ref(r: &str) -> String {
    let last = r.rsplit('/').next().unwrap_or(r);
    if last.contains(':') || r.contains('@') {
        r.to_string()
    } else {
        format!("{r}:latest")
    }
}

/// What the entry `stem` is built on, for a size that says it is only what the build ADDED: its base
/// is another entry with a size of its own. `None` for a pulled image and for `FROM scratch`.
pub(crate) fn built_on(cache: &std::path::Path, stem: &str) -> Option<String> {
    base_of_entry(cache, stem).filter(|b| b != "scratch")
}

/// The reference `image` is built on, from its `.layers` or the older `.base`; `None` for a pulled one.
fn base_of(cache: &std::path::Path, image: &str) -> Option<String> {
    base_of_entry(cache, &super::imagecache::cache_entry_for(cache, image))
}

fn base_of_entry(cache: &std::path::Path, stem: &str) -> Option<String> {
    let text = std::fs::read_to_string(cache.join(format!("{stem}.layers")))
        .or_else(|_| std::fs::read_to_string(cache.join(format!("{stem}.base"))))
        .ok()?;
    text.lines()
        .next()?
        .split_whitespace()
        .next()
        .map(str::to_string)
}

/// Who needs the image `r`: the container's name, and whether it runs, a running one first. One made
/// from an image BUILT ON `r` needs it as much: its files are in `r`'s entry.
fn box_using_image(cache: &std::path::Path, r: &str) -> Option<(String, bool)> {
    let want = normalised_ref(r);
    let needs = |img: &str| {
        let mut next = (!img.is_empty()).then(|| img.to_string());
        // A chain of bases ends; the bound is for a hand-written one that does not.
        for _ in 0..128 {
            let Some(at) = next.take() else { break };
            // `rmi` takes an entry's own name in the cache too.
            if normalised_ref(&at) == want || super::imagecache::cache_entry_for(cache, &at) == r {
                return true;
            }
            next = base_of(cache, &at);
        }
        false
    };
    if let Some(i) = crate::registry::list()
        .into_iter()
        .find(|i| needs(&i.image))
    {
        return Some((i.name, true));
    }
    crate::keepbox::list_matching(|_| true)
        .into_iter()
        .find(|k| needs(&k.meta.image))
        .map(|k| (k.name, false))
}

/// `kern gc --images` while containers have images: remove every image none of them needs, by the
/// question `kern rmi` asks and with its removal, and say which stay and what frees them. `None` when
/// no container has an image: the caller clears the whole cache, leftovers included.
///
/// THE WHOLE CACHE WENT, whoever used it. MEASURED: `kern gc --images` beside a running `alpine`
/// answered 0, and every `kern exec` in it then failed with "No such file or directory": the cache IS
/// a container's lower layer.
/// A container of another runtime directory is not in this registry, so it is not seen here.
pub(super) fn remove_unused(cache: &std::path::Path) -> Option<u64> {
    let runs = crate::registry::list().iter().any(|i| !i.image.is_empty());
    if !runs && crate::keepbox::list_matching(|_| true).is_empty() {
        return None;
    }
    let entries = super::image_entries_in(cache, crate::listing::Detail::Read)
        .0
        .records;
    // ASKED FOR ALL BEFORE ANY GOES: the answer reads the manifests of the images it is about.
    let held: Vec<_> = entries
        .iter()
        .map(|e| box_using_image(cache, &e.name))
        .collect();
    let mut freed = 0;
    for (e, held) in entries.iter().zip(&held) {
        match held {
            Some((name, _)) => println!(
                "kept {}: container '{name}' uses it (`kern rm {name}` frees it)",
                crate::ui::scrub(&e.name)
            ),
            None => freed += remove_image(cache, &e.name).unwrap_or(0),
        }
    }
    Some(freed)
}

/// `kern rmi [-f] <image>...`.
///
/// AN IMAGE A BOX USES IS REFUSED WITHOUT `-f`, in Docker's words. It was removed with "freed 3 B"
/// under a running compose service, whose next `up` then read the service as "definition changed"
/// and rebuilt it (reported). MEASURED on Docker 29: `docker rmi` of the only tag of an image a
/// container uses, running OR stopped, answers `conflict: unable to remove repository reference
/// "<ref>" (must force) - container <id> is using its referenced image <id>` and exits 1.
///
/// WITH `-f` ONLY A STOPPED ONE LOSES IT. The files of a RUNNING container are the image's: removed
/// under it, every `kern exec` failed with "No such file or directory" (measured). Docker keeps the
/// data in that case whatever is asked, "cannot be forced", and so does kern.
pub fn image_rm_with(refs: &[String], force: bool) -> Result<(), Error> {
    if refs.is_empty() {
        return Err(Error::Usage(
            "rmi [-f] <image>... - name at least one image (see `kern images`)",
        ));
    }
    for r in refs {
        super::imagecache::refuse_pin_name(r, "rmi")?;
    }
    let cache = cache_dir();
    for r in refs {
        match box_using_image(&cache, r) {
            Some((name, true)) => {
                return Err(Error::Oci(format!(
                    "conflict: unable to remove repository reference \"{r}\" (cannot be forced) - \
                     running container {name} is using its referenced image. `kern stop {name}` \
                     first"
                )));
            }
            Some((name, false)) if !force => {
                return Err(Error::Oci(format!(
                    "conflict: unable to remove repository reference \"{r}\" (must force) - \
                     container {name} is using its referenced image. `kern rm {name}` first, or \
                     `kern rmi -f`"
                )));
            }
            _ => {}
        }
    }
    let p = crate::ui::Palette::detect();
    let mut missing: Vec<&str> = Vec::new();
    for r in refs {
        match remove_image(&cache, r) {
            Some(freed) => {
                println!(
                    "{}removed{} image '{r}', freed {}",
                    p.g,
                    p.z,
                    human_bytes(freed)
                )
            }
            None => missing.push(r),
        }
    }
    if !missing.is_empty() {
        // AND WHETHER "NO SUCH IMAGE" IS THE WHOLE TRUTH, which is the same question `kern images`
        // answers in its empty branch. A partial delete leaves bytes with no index: there is nothing
        // to remove BY NAME and there is something to reclaim, and sending the reader to `kern images`
        // used to be the end of it - that listing now explains the situation while this error did not,
        // so the two surfaces disagreed about one cache. Reported by an independent host.
        //
        let note = unclaimed_cache_note(&cache);
        return Err(Error::Oci(format!(
            "no such image: {} - `kern images` lists cached images{note}",
            missing.join(", ")
        )));
    }
    Ok(())
}

/// `kern search <query> [--json]` - search Docker Hub (the same registry `kern pull` uses) for
/// public images. Prints name, stars, whether it's an official image, and the description.
pub fn search(query: &str, json: bool) -> Result<(), Error> {
    let results = kern_oci::search(query, 25).map_err(|e| Error::Oci(e.to_string()))?;
    if json {
        let out = kern_common::json_array(&results, |r| {
            format!(
                "{{\"name\":{},\"description\":{},\"stars\":{},\"official\":{}}}",
                json_str(&r.name),
                json_str(&r.description),
                r.stars,
                r.official
            )
        });
        println!("{out}");
    } else if results.is_empty() {
        println!("no images found for '{query}'");
    } else {
        let p = crate::ui::Palette::detect();
        let gl = crate::ui::Glyphs::detect();
        // The description takes what the terminal leaves it, so a row stays one line.
        let room = if std::io::IsTerminal::is_terminal(&std::io::stdout()) {
            crate::ui::term_width(libc::STDOUT_FILENO)
                .saturating_sub(49)
                .clamp(8, 46)
        } else {
            46
        };
        println!(
            "{d}{:<32} {:>6} {:<8} DESCRIPTION{z}",
            "NAME",
            "STARS",
            "OFFICIAL",
            d = p.d,
            z = p.z
        );
        for r in &results {
            // NAME bold-cyan, OFFICIAL a green check, DESCRIPTION dim - all on PLAIN-padded cells so
            // alignment holds. Both name and description are untrusted (registry data) → escapes stripped.
            let name = format!("{}{}{:<32}{}", p.b, p.c, truncate(&r.name, 32), p.z);
            let official = if r.official {
                format!("{}{:<8}{}", p.g, gl.ok, p.z)
            } else {
                format!("{:<8}", "")
            };
            let desc = format!("{}{}{}", p.d, truncate(&r.description, room), p.z);
            println!("{name} {:>6} {official} {desc}", r.stars);
        }
        println!("\npull one with:  kern pull <NAME>");
    }
    Ok(())
}

/// `kern pull <image>` - fetch an OCI image into the **image cache**, the store `--image`, `tag`,
/// `push`, `save` and `images` all read. `--dest <dir>` instead extracts a plain rootfs directory,
/// for `--rootfs` and for copying to an air-gapped host.
///
/// The default used to be the rootfs directory, in the CURRENT directory, which left three problems
/// that were measured rather than argued:
///
/// * `pull X` then `box --image X` **re-downloaded**, because the two verbs wrote to different
///   stores. Anyone pulling before going offline arrived offline without the image.
/// * every pull dropped an extracted rootfs wherever it ran. Two such directories were sitting
///   untracked in a working tree when this was found.
/// * `kern images` did not list what had just been pulled, and `tag`/`push`/`save` could not see it.
///   `examples/build/tag-and-push-local.sh` says "make sure we have a source image cached" above its
///   `kern pull`, and then failed with "no such image" on a clean cache. It passed only when some
///   earlier command happened to have cached the ref.
///
/// The cache fill goes through [`resolve_image_depth`], the same function `box --image` uses, so
/// there is ONE definition of the cache path, the lock, the staging swap, the `.ok` completeness
/// sentinel and the `.image` config sidecar. A second implementation here would be free to drift.
pub fn pull(
    image: &str,
    dest: Option<&str>,
    platform: Option<&str>,
    quiet: bool,
) -> Result<(), Error> {
    crate::progress::quiet_flag(quiet);
    super::imagecache::refuse_pin_name(image, "pull")?;
    // `--platform` INTO THE CACHE goes to that platform's own entry (see `pull_to_cache`), never
    // under the host's: a foreign-arch rootfs stored under a host-arch key was cache poisoning, which
    // is why this used to be refused. A `--platform linux/arm64` build then finds it there.
    if let (Some(p), None) = (platform, dest) {
        let p = kern_oci::Platform::parse(p).map_err(|e| Error::Oci(e.to_string()))?;
        return with_image_platform(Some(p), || pull_into_cache(image, quiet));
    }
    let Some(d) = dest else {
        return pull_into_cache(image, quiet);
    };
    let dest = PathBuf::from(d);
    // `--platform os/arch`: fetch a specific arch from a multi-arch index (default = this host). A
    // foreign arch pulls fine (for inspection/export); a heads-up if it can't run natively here.
    let plat = match platform {
        Some(p) => Some(kern_oci::Platform::parse(p).map_err(|e| Error::Oci(e.to_string()))?),
        None => None,
    };
    println!("pulling {image} -> {}", dest.display());
    // `--dest` is a tree the caller may put anywhere, so an image's setuid bits are cleared (see
    // `kern_oci::SetuidBits`); the cache keeps them.
    kern_oci::pull(image, &dest, plat.as_ref(), kern_oci::SetuidBits::Strip)
        .map_err(|e| Error::Oci(e.to_string()))?;
    if let Some(p) = &plat {
        if !p.is_host() {
            // `kern: note:` and not a bare `note:`. The SDK reads kern's voice off a shared stderr by
            // that prefix, so a diagnostic without it is indistinguishable from something the
            // workload printed and lands in the model's context as if the code had produced it.
            eprintln!(
                "kern: note: pulled linux/{} - it won't run natively on this {} host without a qemu-user + binfmt handler",
                p.as_oci_arch(),
                kern_oci::Platform::host().as_oci_arch()
            );
        }
    }
    println!(
        "done. run it: kern box <name> --rootfs {} -- /bin/sh",
        dest.display()
    );
    Ok(())
}

/// Fill the image cache for `image`, then say what happened. The whole body of work (lock, staging,
/// atomic swap, the `.ok` sentinel, the `.image` sidecar, the concurrent re-check) belongs to
/// [`resolve_image_depth`]; this only decides the POLICY and reports the outcome.
///
/// [`PullPolicy::Missing`], not `Always`: there is no blob cache, so `Always` re-downloads every byte
/// on every invocation (measured on this machine: 4.1 s then 3.3 s for the same alpine, both full
/// transfers). Re-fetching bytes already on disk is the wrong default for a tool whose argument is
/// that it does not waste anything, and "make sure it is cached" is what a pull is for. A deliberate
/// refresh is `kern box --image <ref> --pull always`, which the message points at.
/// An image cached before its repository digest and history were recorded (kern before 0.61.0)
/// gets both at an explicit `kern pull`: the manifest and the config blob are read (no layer), and
/// when the config digest the manifest names is the one the cache holds, it is the same image and
/// what was missing is written beside it. An image whose config declares no history at all is asked
/// again at each explicit pull (one manifest and a few KB; never a box start). A tag that has moved names another image, whose digest would be a lie about this
/// one, so nothing is written and the note says how to fetch the new one. Offline, or for an image
/// the registry no longer has, the entry is left as it is; a pull of a cached image never fails for
/// this.
fn record_repo_digest(image: &str, key: &str, held: &kern_oci::ImageConfig, quiet: bool) {
    let Some(local) = held.digest.as_deref() else {
        return; // a build or a commit: no registry names it
    };
    let cache = cache_dir();
    // The config blob's scratch room, this process's own: two pulls of one image do not share it.
    let scratch = cache.join(format!(".record-{}-{key}", std::process::id()));
    if std::fs::create_dir(&scratch).is_err() {
        return;
    }
    let asked = kern_oci::remote_record_for(
        image,
        super::imagecache::image_platform().as_ref(),
        &scratch,
    );
    // Empty by now (the blob is removed after its check), so the plain, non-recursive removal.
    let _ = std::fs::remove_dir(&scratch);
    let (remote, history) = match asked {
        Ok(r) => r,
        Err(e) => {
            if !quiet {
                eprintln!("kern: note: '{image}' has no recorded repository digest or history, and the registry could not be asked for them ({e})");
            }
            return;
        }
    };
    match remote.repo {
        Some(repo) if remote.config == local => {
            let mut cfg = held.clone();
            if cfg.repo_digest.is_none() {
                cfg.repo_digest = Some(repo);
            }
            if cfg.history.is_empty() {
                cfg.history = history;
            }
            let cfgfile = cache.join(format!("{key}.image"));
            super::imagecache::replace_image_config(&cache, key, &cfgfile, &cfg);
        }
        _ if remote.config != local && !quiet => {
            eprintln!(
                "kern: note: '{image}' now names another image at the registry, so the cached \
                     one keeps no repository digest; `kern box <name> --image {image} --pull \
                     always` fetches the new one"
            );
        }
        _ => {}
    }
}

fn pull_into_cache(image: &str, quiet: bool) -> Result<(), Error> {
    let p = crate::ui::Palette::detect();
    // Was it already there? Asked BEFORE the fetch, so the message can distinguish "downloaded" from
    // "already had it" rather than guessing from a timing or a side effect.
    // The completeness sentinel is `<sanitized>.ok` NEXT TO the `<sanitized>/` directory, not inside
    // it: an entry mid-extraction has the directory and no sentinel, which is what makes a partial
    // pull read as absent.
    let key = sanitize_ref(image);
    // "Already cached" must mean RUNNABLE, not "a sentinel file exists". Asked with the same predicate
    // the pull itself uses, so the message cannot claim a hit the resolver treated as a miss.
    let had = cache_entry_complete(&cache_dir(), &key);
    let (layers, cfg) = resolve_image_depth(image, 0, PullPolicy::Missing)?;
    if had && (cfg.repo_digest.is_none() || cfg.history.is_empty()) {
        record_repo_digest(image, &key, &cfg, quiet);
    }
    // Where the image lives: its own directory, which is the TOP layer. A locally built image rests
    // on base layers too, and this used to print them all joined by `:`, the same text that could
    // not be told apart from a `:` inside a path.
    let path = match layers.as_slice() {
        [] => String::new(),
        [one] => one.clone(),
        [top, rest @ ..] => format!("{top} (+{} base layers)", rest.len()),
    };
    // `-q` PRINTS THE REFERENCE AND NOTHING ELSE, which is the shape the flag means everywhere.
    //
    // MEASURED on Docker 29.1.3: `docker pull --quiet alpine:3.18` prints exactly one line,
    // `docker.io/library/alpine:3.18`, on a miss and on a hit alike, with no status word. A first
    // version of this flag here suppressed the three orientation lines and KEPT `already cached
    // alpine:3.18`, which is a status word and a colour code in a stream a script is reading, and
    // a caller doing `ref=$(kern pull -q x)` got neither the reference nor a clean parse.
    //
    // ⚠️ THE REFERENCE PRINTED IS KERN'S, NOT DOCKER'S. `normalize_ref` adds the default tag and
    // nothing else, so `alpine` yields `alpine:latest`, where Docker yields
    // `docker.io/library/alpine:latest`. Printing Docker's fully-qualified form would name a cache
    // key kern does not have: the cache is keyed on the reference as given. The SHAPE matches (one
    // line, the reference, no decoration); the VALUE is the one this runtime can be asked about
    // afterwards, which is the half a script actually uses.
    if quiet {
        println!("{}", kern_oci::normalize_ref(image));
        return Ok(());
    }
    println!(
        "{g}{}{z} {image}",
        if had { "already cached" } else { "pulled" },
        g = p.g,
        z = p.z
    );
    {
        println!(
            "{d}  run it:  kern box <name> --image {image} -- /bin/sh{z}",
            d = p.d,
            z = p.z
        );
        println!(
            "{d}  cached at {path}  ·  `kern images` lists it  ·  `kern box <name> --image {image} --pull always` re-fetches it{z}",
            d = p.d,
            z = p.z
        );
    }
    Ok(())
}

/// `kern push <local-ref> [as <remote-ref>]` - publish a locally-cached image to a registry as a
/// single-layer OCI image. The image must be present in the cache (pull/build it first). A push to a
/// private repo needs `kern login`. The rootfs is materialized (flat cache dir, or the overlay chain
/// squashed) and packed into one layer.
pub fn push(local_ref: &str, remote_ref: Option<&str>) -> Result<(), Error> {
    // A MULTI-PLATFORM IMAGE (`kern build --platform a,b`) is published as docker's buildx publishes
    // it: each variant by digest, then a manifest list under the name, so a pull on each machine
    // gets its own architecture.
    if let Some(variants) = crate::commands::read_platforms(local_ref) {
        let remote = remote_ref.unwrap_or(local_ref);
        let record_dir = cache_dir().join(format!(".push-index-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&record_dir);
        std::fs::create_dir_all(&record_dir)
            .map_err(|e| Error::Oci(format!("push work dir: {e}")))?;
        let mut pushed = Vec::with_capacity(variants.len());
        let mut failed = None;
        for (n, (p, variant)) in variants.iter().enumerate() {
            kern_common::progress!("→ {}/{}: {variant}", p.os, p.arch);
            let record = record_dir.join(format!("{n}"));
            let r = as_box_root_first("push", |ids| {
                push_once_to(variant, remote, Some(&record), ids)
            });
            match r.and_then(|()| read_pushed(&record)) {
                Ok(m) => pushed.push(m),
                Err(e) => {
                    failed = Some(e);
                    break;
                }
            }
        }
        let _ = std::fs::remove_dir_all(&record_dir);
        if let Some(e) = failed {
            return Err(e);
        }
        return kern_oci::push_index(remote, &pushed).map_err(|e| Error::Oci(e.to_string()));
    }
    // A push that failed half way has uploaded nothing a retry would corrupt: blobs are addressed by
    // digest, so sending one twice is a no-op at the registry.
    as_box_root_first("push", |ids| {
        push_once_to(local_ref, remote_ref.unwrap_or(local_ref), None, ids)
    })
}

/// What [`push_once_to`] recorded for one variant: digest, size, architecture, one per line.
fn read_pushed(record: &std::path::Path) -> Result<kern_oci::PushedManifest, Error> {
    let body = std::fs::read_to_string(record)
        .map_err(|e| Error::Oci(format!("push record {}: {e}", record.display())))?;
    let mut l = body.lines();
    match (l.next(), l.next().and_then(|s| s.parse().ok()), l.next()) {
        (Some(d), Some(size), Some(a)) => Ok(kern_oci::PushedManifest {
            digest: d.to_string(),
            size,
            architecture: a.to_string(),
        }),
        _ => Err(Error::Oci(format!(
            "push record {} is incomplete",
            record.display()
        ))),
    }
}

/// Run one materialize-and-pack (`save` or `push`) as root of the id-mapped namespace when this host
/// has a subordinate uid range, and as this user when it has none or that namespace cannot be made.
///
/// IN THE NAMESPACE FIRST, because only there does an export keep the image's owners. A layered image
/// is squashed by a copy, and a copy made as this user cannot give a file to anyone else: MEASURED
/// 07/12, `kern push` of an image with a `browser` user (1000) came back from the registry with
/// `/home/browser` owned by root, and every other owner lost with it. Inside the namespace the
/// copier keeps ownership and the packer reads the box's ids directly ([`kern_oci::ExportIds::IDENTITY`]).
///
/// And there only can it read the whole image. A rootless pull on such a host extracts an image with
/// its own ownership, so a Debian base keeps `/var/cache/apt/archives/partial` as `drwx------ _apt`,
/// which on disk is uid `100041`: MEASURED on an Ubuntu host with a subuid allocation, as this user
/// `kern save python:3.12-slim` failed on EACCES, and a built image on the Python base could be neither
/// saved nor pushed.
///
/// AS THIS USER, the ids on disk are translated by the same map a box is started with
/// ([`kern_oci::ExportIds::shifted`]): this user is the box's root, the range its other ids. A failure
/// INSIDE the namespace is the answer and is not repeated as this user, which could only lose more.
fn as_box_root_first(
    what: &str,
    attempt: impl Fn(&kern_oci::ExportIds) -> Result<(), Error>,
) -> Result<(), Error> {
    // SAFETY: geteuid/getegid cannot fail.
    let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
    let range = kern_isolation::id_range_signature().and_then(|sig| {
        let n: Vec<u64> = sig.split(':').filter_map(|x| x.parse().ok()).collect();
        match n.as_slice() {
            [su, uc, sg, gc] => Some((*su, *uc, *sg, *gc)),
            _ => None,
        }
    });
    if range.is_some() {
        // The child is a fork: its error comes back through a file, its message whole.
        let said = cache_dir().join(format!(".{what}-error-{}", std::process::id()));
        let _ = std::fs::remove_file(&said);
        let ran = kern_isolation::with_id_mapped_userns(|_| {
            match attempt(&kern_oci::ExportIds::IDENTITY) {
                Ok(()) => 0,
                Err(e) => {
                    let _ = std::fs::write(&said, e.to_string());
                    1
                }
            }
        });
        let message = std::fs::read_to_string(&said).ok();
        let _ = std::fs::remove_file(&said);
        match ran {
            Ok(0) => return Ok(()),
            Ok(code) => {
                return Err(Error::Oci(message.unwrap_or_else(|| {
                    format!("{what} failed in kern's id-mapped namespace (exit {code})")
                })))
            }
            // No namespace to be had here (a host that restricts user namespaces): nothing ran, so
            // nothing was written, and the attempt is made as this user.
            Err(_) => {}
        }
    }
    let ids = if euid == 0 && range.is_none() {
        // Root with no range extracts an image with its own ids: they are the box's.
        kern_oci::ExportIds::IDENTITY
    } else {
        kern_oci::ExportIds::shifted(u64::from(euid), u64::from(egid), range)
    };
    attempt(&ids)
}

/// Push `local_ref` as `remote`: under the tag, or, with `record`, under its manifest's own digest
/// (one variant of a manifest list), writing what was pushed into `record`. A file and not a return
/// value because the attempt runs in a forked child (see [`as_box_root_first`]).
fn push_once_to(
    local_ref: &str,
    remote: &str,
    record: Option<&std::path::Path>,
    ids: &kern_oci::ExportIds,
) -> Result<(), Error> {
    // Materialize the image to a single rootfs directory. A flat pulled image IS a cache dir; a
    // layered/built image is squashed into a temp dir via its overlay chain so we push one layer.
    let (rootfs, config, cleanup) = materialize_image(local_ref)?;
    // Scratch dir for the layer/config blobs, cleaned up on exit.
    let work = cache_dir().join(format!(".push-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).map_err(|e| Error::Oci(format!("push work dir: {e}")))?;

    let result = match record {
        None => kern_oci::push(remote, &rootfs, &config, &work, ids)
            .map_err(|e| Error::Oci(e.to_string())),
        Some(rec) => kern_oci::push_by_digest(remote, &rootfs, &config, &work, ids)
            .map_err(|e| Error::Oci(e.to_string()))
            .and_then(|m| {
                std::fs::write(
                    rec,
                    format!("{}\n{}\n{}\n", m.digest, m.size, m.architecture),
                )
                .map_err(|e| Error::Oci(format!("push record: {e}")))
            }),
    };

    let _ = std::fs::remove_dir_all(&work);
    if let Some(tmp) = cleanup {
        remove_build_tree(&tmp); // squashed rootfs (overlay merge) → force-clean mode-000 dirs
    }
    result
}

pub fn save(images: &[String], out: Option<&str>) -> Result<(), Error> {
    // `-o` writes a tar to a host path: refuse a registry destination, or `save img -o <runtime>/kern/…`
    // would clobber a peer's posture record (same WRITE class as `kern cp` box→host).
    if let Some(o) = out {
        crate::secret::guard_host_write_path(o, "save -o")?;
    }
    // SAID BEFORE ANYTHING IS READ: tar's own refusal arrived in the system's language, with a hint
    // about the disk under it.
    if out.is_none() && std::io::IsTerminal::is_terminal(&std::io::stdout()) {
        return Err(Error::Oci(format!(
            "an image archive is not written to a terminal: `kern save {} -o image.tar`, or \
             redirect the output to a file",
            images.join(" ")
        )));
    }
    // ONE ATTEMPT that ran: a failure inside the namespace is not repeated (see `as_box_root_first`),
    // so an archive already streaming to stdout never gets a second one appended after it.
    as_box_root_first("save", |ids| save_once(images, out, ids))?;
    // On stderr so a `kern save img > img.tar` (stdout) stream stays clean.
    kern_common::progress!(
        "✓ saved '{}'{}",
        images.join("', '"),
        out.map(|o| format!(" → {o}")).unwrap_or_default()
    );
    Ok(())
}

fn save_once(images: &[String], out: Option<&str>, ids: &kern_oci::ExportIds) -> Result<(), Error> {
    // Every image materialised first, so one that does not exist fails before any archive is begun.
    let mut made = Vec::with_capacity(images.len());
    let mut failed = None;
    for image in images {
        match materialize_image(image) {
            Ok(m) => made.push(m),
            Err(e) => {
                failed = Some(e);
                break;
            }
        }
    }
    let result = match failed {
        Some(e) => Err(e),
        None => {
            let work = cache_dir().join(format!(".save-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&work);
            std::fs::create_dir_all(&work)
                .map_err(|e| Error::Oci(format!("save work dir: {e}")))?;
            // `docker load` REJECTS a bare repo with no tag ("invalid tag 'alpine'"), so the RepoTag
            // must be a full `repo:tag` - normalise a tagless ref to `…:latest` (matching how `docker
            // save alpine` writes `alpine:latest`). Keeps kern↔docker save/load interop working.
            let tags: Vec<String> = images.iter().map(|i| ensure_repo_tag(i)).collect();
            let items: Vec<kern_oci::SaveItem<'_>> = made
                .iter()
                .zip(&tags)
                .map(|((rootfs, config, _), tag)| kern_oci::SaveItem {
                    rootfs,
                    config,
                    repo_tags: std::slice::from_ref(tag),
                })
                .collect();
            let r = kern_oci::save_many(&items, out.map(std::path::Path::new), &work, ids)
                .map_err(|e| Error::Oci(e.to_string()));
            let _ = std::fs::remove_dir_all(&work);
            r
        }
    };
    for (_, _, cleanup) in made {
        if let Some(tmp) = cleanup {
            remove_build_tree(&tmp);
        }
    }
    result
}

/// `kern load [-i file]` - import an image from a `docker save`-format tar (kern's OR docker's), file
/// or stdin. Every tar is vetted + extracted through the SAME hardened path as `pull` (an archive is
/// as untrusted as a registry image).
/// Clear what an image named `stem` was before another is written under that name: the `.ok` marker
/// FIRST, so an interrupted replacement never leaves a half-image `images` or `push` trusts, then the
/// rootfs forms and every sidecar that describes its content. ONE list for `tag`, `commit` and
/// `load`. They kept three: `commit` and `load` missed `.platforms`, so after a multi-platform build
/// a committed or loaded image of the same name was pushed as the OLD variants (found by audit), and
/// `load` cleared the directory alone, leaving a previous image's `.layers` and `.base` beside it.
///
/// THE SIDECARS ARE `CACHE_SIDECARS`, not a list of their own: this one had drifted to seven of the
/// eleven, so a replaced entry kept a previous image's `.owners`, `.flatkey` and `.size`. `.lock` is
/// the one left alone, because removing a lock file someone holds would let a second writer in.
fn clear_for_replace(cache: &std::path::Path, stem: &str) {
    let _ = std::fs::remove_file(cache.join(format!("{stem}.ok")));
    for suffix in ["", ".diff"].into_iter().chain(
        super::imagecache::CACHE_SIDECARS
            .into_iter()
            .filter(|s| *s != ".lock" && *s != ".ok"),
    ) {
        let p = cache.join(format!("{stem}{suffix}"));
        let _ = std::fs::remove_dir_all(&p);
        let _ = std::fs::remove_file(&p);
    }
}

/// `kern image load --from-docker <image>...`: images out of Docker's own engine into kern's cache,
/// through `docker save` to an archive in the cache and kern's `load` of it, for someone who has
/// Docker and tries kern beside it. Nothing of Docker's changes: `save` only reads.
pub fn load_from_docker(images: &[String]) -> Result<(), Error> {
    let (cli, unset) = crate::dockershim::dockers_own_cli().ok_or_else(|| {
        Error::Cli(
            "load --from-docker: no Docker CLI here (the only `docker` in PATH is kern's), so there \
             is no Docker engine to take images from"
                .to_string(),
        )
    })?;
    let cache = cache_dir();
    own_only_dir(&cache).map_err(|e| Error::Oci(format!("cache dir: {e}")))?;
    let tar = cache.join(format!(".from-docker-{}.tar", std::process::id()));
    let _ = std::fs::remove_file(&tar);
    let mut cmd = std::process::Command::new(&cli);
    cmd.arg("save").arg("-o").arg(&tar).arg("--").args(images);
    for v in unset {
        cmd.env_remove(v);
    }
    let out = cmd
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| Error::Cli(format!("load --from-docker: {}: {e}", cli.display())))?;
    if !out.status.success() {
        let _ = std::fs::remove_file(&tar);
        let said = String::from_utf8_lossy(&out.stderr);
        return Err(Error::Cli(format!(
            "load --from-docker: `docker save` failed: {}",
            said.trim()
        )));
    }
    let tar_s = tar.to_string_lossy().into_owned();
    let r = load(Some(&tar_s));
    let _ = std::fs::remove_file(&tar);
    r
}

pub fn load(input: Option<&str>) -> Result<(), Error> {
    let cache = cache_dir();
    own_only_dir(&cache).map_err(|e| Error::Oci(format!("cache dir: {e}")))?;
    let work = cache.join(format!(".load-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    let loaded = kern_oci::load(input.map(std::path::Path::new), &work).map_err(|e| match input {
        Some(f) => Error::Oci(format!("load {f}: {e}")),
        None => Error::Oci(format!("load from standard input: {e}")),
    });
    let loaded = match loaded {
        Ok(l) => l,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&work);
            return Err(e);
        }
    };
    // AN ARCHIVE NAMING A PIN IS REFUSED WHOLE, before any of its images lands: its names are the
    // archive's, and one of them would replace a kept box's image.
    for t in loaded.iter().flat_map(|img| img.repo_tags.iter()) {
        if let Err(e) = super::imagecache::refuse_pin_name(t, "load") {
            let _ = std::fs::remove_dir_all(&work);
            return Err(e);
        }
    }
    for img in &loaded {
        let Some(primary) = img.repo_tags.first() else {
            eprintln!("kern: loaded an untagged image (skipped - no name to reference it by)");
            continue;
        };
        let safe = sanitize_ref(primary);
        let dest = cache.join(&safe);
        // THE ENTRY'S LOCK, as a pull of it holds: a pull still running (waiting on a registry)
        // finishes, or fails and clears what it made, before this replaces the entry. See
        // `imagecache::entry_lock`. Held until the entry is sealed.
        let _lock = super::imagecache::entry_lock(&cache, &safe)?;
        clear_for_replace(&cache, &safe);
        // Place the assembled rootfs as the image's cache dir + write the sentinel and config sidecar,
        // the exact on-disk shape of a flat pulled image (so `box --image <tag>` / `images` see it).
        std::fs::rename(&img.rootfs, &dest).map_err(|e| Error::Oci(format!("load rootfs: {e}")))?;
        write_image_config(&cache.join(format!("{safe}.image")), &img.config)
            .map_err(|e| Error::Oci(format!("load image config: {e}")))?;
        // `load` keeps an image's setuid bits, as the pull into the cache does. The config is
        // written first and the sentinel last, by the one writer every path uses.
        super::imagecache::seal_entry(
            &cache,
            &safe,
            primary,
            super::imagecache::Owners::ThisProcess,
            true,
        )
        .map_err(|e| Error::Oci(format!("load sentinel: {e}")))?;
        println!("loaded '{primary}'");
        // Extra RepoTags become aliases (content-shared where possible), like `docker load`.
        for t in img.repo_tags.iter().skip(1) {
            if tag(primary, t).is_ok() {
                println!("loaded '{t}'");
            }
        }
    }
    let _ = std::fs::remove_dir_all(&work);
    Ok(())
}

/// `kern tag <src> <dst>` - give a cached image a second name, so `build -t x` then `tag x y:1.0` then
/// `push y:1.0` works like Docker. Content-addressed: the shared `L/` build layers are NOT duplicated -
/// a layered image's `.layers` manifest is copied and simply references the same layer keys (which `gc`
/// keeps alive while ANY `.layers` names them). A flat/single-diff image's rootfs dir IS copied (it's the
/// image's own bytes). Both names are `sanitize_ref`'d, so a `dst` like `../../etc` can't escape the cache
/// (it maps to a safe key) - the same collision-free key rule as every other cache path.
pub fn tag(src: &str, dst: &str) -> Result<(), Error> {
    super::imagecache::refuse_pin_name(dst, "tag")?;
    let cache = cache_dir();
    own_only_dir(&cache).map_err(|e| Error::Oci(format!("cache dir: {e}")))?;
    // `--platform`: the source is that platform's entry, by the rule the pull uses; the new name is
    // a plain one, as `docker tag` of an arm64 image gives a name that is arm64.
    let src_safe = super::imagecache::cache_entry_for(&cache, src);
    let dst_safe = sanitize_ref(dst);
    if src_safe == dst_safe {
        return Ok(()); // tagging to the same key is a no-op (not an error, like Docker)
    }
    // The `.ok` marker is the "this image exists" sentinel - its absence means not cached.
    let src_ok = cache.join(format!("{src_safe}.ok"));
    if !src_ok.exists() {
        return Err(Error::Oci(format!(
            "no such image '{src}' - `kern images` lists cached images"
        )));
    }
    // Clear any PRIOR image at `dst` FIRST (all forms) - otherwise re-tagging over an existing image
    // would leave stale files from the old one (a hybrid rootfs) or a mismatched sidecar. Like Docker,
    // a tag REPLACES the destination. The `.ok` marker is written LAST (below), so an interrupted
    // re-tag can't leave a half-image that `images`/`push` treats as valid.
    //
    // This ran AFTER the `.image` copy and deleted the sidecar that copy had just written, so every
    // tagged image lost its entrypoint/cmd/env/workdir/user: `kern tag app app2` produced an `app2`
    // that refused to run with "this image declares no entrypoint or command". The clear has to come
    // before anything is written to `dst`, not after.
    if src_safe != dst_safe {
        clear_for_replace(&cache, &dst_safe);
    }
    // Copy the config sidecar (best-effort: an old image may predate it).
    let cp_file = |suffix: &str| -> Result<(), Error> {
        let from = cache.join(format!("{src_safe}{suffix}"));
        if from.exists() {
            std::fs::copy(&from, cache.join(format!("{dst_safe}{suffix}")))
                .map_err(|e| Error::Oci(format!("tag {suffix}: {e}")))?;
        }
        Ok(())
    };
    cp_file(".image")?;
    // A multi-platform image's variant list travels with the name, so `push` of the new name still
    // publishes every platform.
    cp_file(".platforms")?;
    cp_file(".setuid")?;
    // Copy the rootfs form. Exactly one of these exists per image (mirrors `materialize_image`):
    //  - flat pulled image:  `<safe>/`         → copy the dir (the image's own bytes)
    //  - single-diff build:  `<safe>.diff/`    → copy the dir
    //  - multi-layer build:  `<safe>.layers` (+ `.base`) → copy the manifest files; `L/` layers are
    //    shared/content-addressed and referenced, never duplicated.
    let flat = cache.join(&src_safe);
    let diff = cache.join(format!("{src_safe}.diff"));
    let layers = cache.join(format!("{src_safe}.layers"));
    if flat.is_dir() {
        copy_tree(&flat, &cache.join(&dst_safe))?;
    } else if layers.exists() {
        cp_file(".layers")?;
        cp_file(".base")?;
    } else if diff.is_dir() {
        // A single-diff image is `<safe>.diff/` stacked over its `<safe>.base` marker (the base ref) -
        // `resolve_image` needs BOTH, so copy the diff dir AND the base marker, or the tag would fail to
        // resolve (no `.base` → fall through to a re-pull).
        copy_tree(&diff, &cache.join(format!("{dst_safe}.diff")))?;
        cp_file(".base")?;
    } else {
        return Err(Error::Oci(format!(
            "image '{src}' is cached but has no rootfs form - try re-pulling"
        )));
    }
    // The `.ok` marker LAST (so an interrupted tag leaves no half-image that `images`/`push` sees),
    // storing the human `dst` ref as its content (what `kern images` displays). A TAG SHARES THE
    // SOURCE'S FILES, so it carries the source's owner mark rather than this process's.
    super::imagecache::seal_entry(
        &cache,
        &dst_safe,
        dst,
        super::imagecache::Owners::CopyOf(&src_safe),
        false,
    )
    .map_err(|e| Error::Oci(format!("tag marker: {e}")))?;
    println!("tagged '{src}' → '{dst}'");
    Ok(())
}

/// `kern commit <box> <image>`: snapshot a RUNNING box's current filesystem into a reusable local
/// image, so an expensive setup (apt/pip installs, warmed caches, compiled artifacts) is baked once and
/// the next `kern box --image <image>` starts warm. This is kern's answer to a "resume the session"
/// workflow WITHOUT CRIU: it captures the FILESYSTEM, not live memory, so processes restart fresh (write
/// state to disk if you need it back). Docker's `commit`, daemonless.
///
/// The box's kernel-MERGED overlay view is read straight from `/proc/<pid1>/root` (the same confined
/// handle `kern cp` uses), so overlay whiteouts and opaque dirs are already resolved by the kernel, no
/// manual layer-flattening. The copy stays on the rootfs's own filesystem, so every separate mount (the
/// box's `/proc`, `/sys`, `/dev`, `/dev/shm`, and every `-v` volume / workspace / secret) is skipped
/// automatically: the snapshot is the image content, never a bind-mounted host path.
///
/// Consistency under active writes: where the box has a dedicated cgroup (systemd-user delegation, or
/// root), commit FREEZES it for the snapshot so files are captured whole. Where it does NOT (a host
/// without cgroup delegation), the freeze is a no-op and a file the workload is actively rewriting can be
/// captured MID-WRITE, i.e. TRUNCATED to a valid prefix, not byte-corrupted (a `commit` of a box in the
/// middle of `echo … > big` may yield a shorter `big`). It is never a torn mix of old+new bytes; for a
/// structured file (a DB, a tar) that truncation still means "quiesce the box, or use --memory-backed
/// scratch, before committing under heavy write load". Freeze support is what the boards/prod provide.
/// The history a committed image has: the box's image's own (empty for a `--rootfs` box, or an image
/// cached before history was kept), and one step for the commit.
fn committed_history(box_image: &str, box_ref: &str) -> Vec<kern_oci::HistoryEntry> {
    let mut h = if box_image.is_empty() {
        Vec::new()
    } else {
        read_image_config(&cache_dir().join(format!("{}.image", sanitize_ref(box_image)))).history
    };
    h.push(kern_oci::HistoryEntry {
        created: Some(kern_common::rfc3339(registry::now_unix())),
        created_by: format!("kern commit {box_ref}"),
        comment: None,
        empty_layer: false,
        layer_size: None,
    });
    h
}

/// The image's own `/etc/hosts`, `/etc/hostname` and `/etc/resolv.conf` into a commit's tree `out`.
/// A box has its own bound over them (`registry::fresh_etc_dir`), so the copy skipped them as mount
/// points; the image's were kept beside them as `<name>.image`. Only into a real `etc` directory
/// of `out` (never through a symlink the image shipped), only where the copy left no file, and
/// never following one: `out` is kern's own cache, and nothing here may write outside it.
fn restore_image_etc_files(out: &std::path::Path, name: &str) {
    use std::os::unix::fs::OpenOptionsExt as _;
    let Ok(dir) = registry::etc_dir_of(name) else {
        return;
    };
    let etc = out.join("etc");
    if !std::fs::symlink_metadata(&etc).is_ok_and(|m| m.is_dir()) {
        return;
    }
    for f in ["hosts", "hostname", "resolv.conf"] {
        let Ok(original) = std::fs::read(dir.join(format!("{f}.image"))) else {
            continue;
        };
        let Ok(mut file) = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(etc.join(f))
        else {
            continue;
        };
        let _ = std::io::Write::write_all(&mut file, &original);
    }
}

pub fn commit(box_ref: &str, image: &str) -> Result<(), Error> {
    super::imagecache::refuse_pin_name(image, "commit")?;
    let inst = registry::find_ref(box_ref).ok_or_else(|| {
        Error::Sandbox(format!("no running box '{box_ref}'; `kern ps` lists them"))
    })?;
    // PID 1 inside the box: the registry value when it is still the process we registered, else the
    // supervisor's sole child.
    let pid1 = match inst.live_pid1() {
        Some(p) => p,
        None => registry::box_init_under(inst.pid).ok_or_else(|| {
            Error::Sandbox(format!(
                "box '{box_ref}' has no resolvable init pid (is it still running?)"
            ))
        })?,
    };
    let root = crate::openat2::box_root_fd(pid1).map_err(|e| {
        Error::Sandbox(format!(
            "box '{box_ref}' is not accessible ({e}); is it running?"
        ))
    })?;
    // The set of NESTED mount points to skip: the box's `/proc`, `/sys/fs/cgroup`, `/dev` (+ its device
    // nodes and `/dev/shm`), and every `-v` volume / workspace / secret. Read from the box's own mount
    // table so nothing outside the image's own filesystem is baked in (a secret in a volume must never
    // land in the committed image). NOT filterable by `st_dev`: overlayfs (xino=off) reports a different
    // device per underlying layer, so the rootfs itself spans several devices.
    let skip = box_mount_points(pid1);

    // READ BEFORE ANYTHING IS REPLACED: the image it ran can be the one this commit takes the name of.
    let started = super::committed::Started::of(&inst.name);
    let config = started.config();
    let cache = cache_dir();
    own_only_dir(&cache).map_err(|e| Error::Oci(format!("cache dir: {e}")))?;
    let dst_safe = sanitize_ref(image);
    // Replace any prior image at this ref (all rootfs forms + sidecars), exactly like `tag`. The `.ok`
    // marker is written LAST, so an interrupted commit never leaves a half-image that `images` trusts.
    clear_for_replace(&cache, &dst_safe);
    let out = cache.join(&dst_safe);
    // Freeze the box for the snapshot so the workload cannot swap a file between our metadata read and the
    // content copy (a commit-time TOCTOU): a frozen cgroup runs no task. Best-effort and RAII: a box with
    // no dedicated cgroup simply isn't frozen (as `pause` reports), and the guard thaws on EVERY exit,
    // including the `?` early return from the copy below.
    let _freeze = FreezeGuard::freeze(inst.cgroup_pid());
    copy_rootfs_snapshot(std::os::fd::AsFd::as_fd(&root), &out, &skip)?;
    drop(_freeze); // thaw before the (non-filesystem) config/marker writes below
    restore_image_etc_files(&out, &inst.name);

    let mut cfg = config;
    // The image the box ran, then this commit, as `docker commit` appends one step to its
    // image's history.
    cfg.history = committed_history(&started.image, box_ref);
    // The box ran on this machine, so its filesystem is this machine's architecture.
    cfg.architecture = Some(kern_oci::Platform::host().as_oci_arch().to_string());
    write_image_config(&cache.join(format!("{dst_safe}.image")), &cfg)
        .map_err(|e| Error::Oci(format!("commit image config: {e}")))?;
    super::imagecache::seal_entry(
        &cache,
        &dst_safe,
        image,
        super::imagecache::Owners::ThisProcess,
        false,
    )
    .map_err(|e| Error::Oci(format!("commit marker: {e}")))?;
    println!("committed box '{box_ref}' → image '{image}'  (run: kern box <name> --image {image})");
    Ok(())
}

#[cfg(test)]
mod glob_tests {
    use super::{glob_match, render_image_format, ImageEntry};

    /// TOTALITY AND TERMINATION: no pattern makes the matcher loop or panic, and backtracking is
    /// bounded.
    ///
    /// A glob with backtracking is where a matcher becomes a denial of service: the naive recursive
    /// form on `a*a*a*a*a*b` against a string of `a`s is exponential, and the reference this filter
    /// takes comes off a command line. This one is ITERATIVE and its cursor only moves forward - a
    /// star records where to resume and the resume point advances by one each time, so the work is
    /// bounded by pattern length times subject length and nothing can revisit a position twice.
    ///
    /// Exhaustive over the alphabet that decides its control flow, at every length where a star can
    /// interact with a literal, in both directions (pattern and subject drawn from the same space).
    #[test]
    fn glob_terminates_on_every_short_pattern_and_subject() {
        let alphabet = *b"*ab";
        let words = |len: usize| -> Vec<String> {
            let mut out = Vec::new();
            for i in 0..alphabet.len().pow(len as u32) {
                let mut x = i;
                let mut s = String::new();
                for _ in 0..len {
                    s.push(alphabet[x % alphabet.len()] as char);
                    x /= alphabet.len();
                }
                out.push(s);
            }
            out
        };
        for plen in 0..=4 {
            for p in words(plen) {
                for slen in 0..=4 {
                    for s in words(slen) {
                        // The property is that it RETURNS. A wrong answer is caught by the table
                        // below; a hang or a panic is caught here and by nothing else.
                        let _ = glob_match(&p, &s);
                    }
                }
            }
        }
        // THE PATHOLOGICAL SHAPE, the one a naive matcher dies on, against a long subject.
        let subject = "a".repeat(2000);
        assert!(!glob_match("a*a*a*a*a*a*a*a*b", &subject));
        assert!(glob_match(&"*".repeat(500), &subject));

        // And the answers themselves, so termination is not being bought with wrongness.
        for (pat, subj, want) in [
            ("*", "anything", true),
            ("**", "anything", true),
            ("", "", true),
            ("", "x", false),
            ("a*", "abc", true),
            ("*c", "abc", true),
            ("a*c", "abc", true),
            ("a*c", "abd", false),
            ("alpine:3.19", "alpine:3.19", true),
            ("alpine", "alpine:3.19", false),
            ("*:3.19", "alpine:3.19", true),
            ("a*b*c", "axxbyyc", true),
            ("a*b*c", "axxbyy", false),
        ] {
            assert_eq!(glob_match(pat, subj), want, "{pat:?} vs {subj:?}");
        }
    }

    /// The reference split is the part that gets silently wrong: a registry PORT looks exactly like
    /// a tag, and splitting there would name a repository that does not exist. These pin both sides.
    #[test]
    fn image_format_splits_reference_into_repository_and_tag() {
        let row = |name: &str| ImageEntry {
            name: name.to_string(),
            size: 7_340_032,
            pulled: 0,
            dangling: false,
            platform: None,
            stem: String::new(),
        };
        let r = |name: &str, t: &str| render_image_format(t, &row(name), None).unwrap();
        assert_eq!(r("alpine:3.19", "{{.Repository}}:{{.Tag}}"), "alpine:3.19");
        // NO TAG resolves to `latest`, which is the tag it actually resolves to.
        assert_eq!(r("alpine", "{{.Repository}}:{{.Tag}}"), "alpine:latest");
        // A REGISTRY PORT IS NOT A TAG: what follows the last colon carries a `/`, so the whole
        // thing is the repository.
        assert_eq!(
            r("localhost:5000/app", "{{.Repository}}:{{.Tag}}"),
            "localhost:5000/app:latest"
        );
        assert_eq!(
            r("localhost:5000/app:1.0", "{{.Repository}}|{{.Tag}}"),
            "localhost:5000/app|1.0"
        );
        // The other tokens, and literal text around them.
        assert_eq!(r("alpine:3.19", "[{{.Reference}}]"), "[alpine:3.19]");
        assert_eq!(r("alpine:3.19", "{{.Dangling}}"), "false");
        assert!(r("alpine:3.19", "{{.Size}}").contains('M'));
        // An unknown token is REFUSED, not rendered empty: blank columns read as "this image has
        // no tag" to whatever parses the line.
        assert!(render_image_format("{{.CreatedSince}}", &row("alpine"), None).is_err());
        assert!(render_image_format("{{.Repository}", &row("alpine"), None).is_err());
        // The repository digest the pull recorded, `<none>` as Docker prints a missing one.
        assert_eq!(
            render_image_format("{{.Digest}}", &row("alpine"), Some("sha256:ab")).ok(),
            Some("sha256:ab".to_string())
        );
        assert_eq!(r("alpine", "{{.Digest}}"), "<none>");
    }

    /// The census behind "N entries that no image claims", driven against a synthetic wreck rather
    /// than against whatever this machine has cached.
    ///
    /// THE SHAPE IS THE ONE A PARTIAL DELETE LEAVES, which is how the sentence came to exist: the
    /// index files (`.ok`, `.image`, `.size`) are gone and the extracted rootfs is not. The lock
    /// file is kern's own and holds no bytes, so counting it inflated the number over a cache with
    /// ONE leftover image - measured 2 before this, 1 after, same bytes.
    #[test]
    fn the_orphan_cache_census_counts_leftovers_and_not_kerns_own_locks() {
        let root = std::env::temp_dir().join(format!("kern-census-{}-{:?}", std::process::id(), {
            use std::hash::{Hash, Hasher};
            let mut h = std::collections::hash_map::DefaultHasher::new();
            std::thread::current().id().hash(&mut h);
            h.finish()
        }));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("alpine_3_19-abc/bin")).expect("synthetic cache");
        std::fs::write(root.join("alpine_3_19-abc/bin/busybox"), vec![7u8; 1024]).unwrap();
        std::fs::write(root.join("alpine_3_19-abc.lock"), b"").unwrap();
        // Written by LISTING the image, so a wreck that was ever listed carries one. Measured: it
        // made this count say 2 over one leftover.
        std::fs::write(root.join("alpine_3_19-abc.size"), b"7340032").unwrap();

        let (entries, bytes) = super::orphan_cache_census(&root);
        assert_eq!(entries, 1, "one leftover image, not kern's own sidecars");
        assert_eq!(bytes, 1024, "the bytes come from under the leftover");

        // A second leftover counts, and a second lock still does not.
        std::fs::create_dir_all(root.join("debian_12-def")).unwrap();
        std::fs::write(root.join("debian_12-def/rootfs.bin"), vec![1u8; 512]).unwrap();
        std::fs::write(root.join("debian_12-def.lock"), b"").unwrap();
        assert_eq!(super::orphan_cache_census(&root), (2, 1536));

        // An empty cache has nothing to say, which is the branch that must stay silent.
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        assert_eq!(super::orphan_cache_census(&root), (0, 0));
        // And a directory that does not exist answers the same rather than failing.
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(super::orphan_cache_census(&root), (0, 0));
    }

    /// `kern rmi`'s extra sentence, and the PREMISE that decides whether it may be said at all.
    ///
    /// The first version said it unconditionally, and my own negative control against a healthy
    /// cache reported `187 entries (6.5G) that no image claims` about 187 good images. So the
    /// listable case is the one this test exists for; the other two only pin the message.
    #[test]
    fn rmi_names_unclaimed_bytes_only_when_the_cache_lists_nothing() {
        let root = std::env::temp_dir().join(format!(
            "kern-rminote-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);

        // 1. A cache that LISTS an image says nothing extra, even though the directory is full.
        //    `cache_entry_complete` wants `<ref>.ok` + `<ref>.image` + a dir with no `.kern-*` blob.
        std::fs::create_dir_all(root.join("alpine_3_19-abc")).expect("synthetic cache");
        std::fs::write(root.join("alpine_3_19-abc/rootfs.bin"), vec![3u8; 2048]).unwrap();
        std::fs::write(root.join("alpine_3_19-abc.ok"), b"").unwrap();
        std::fs::write(root.join("alpine_3_19-abc.image"), b"{}").unwrap();
        assert_eq!(
            super::unclaimed_cache_note(&root),
            "",
            "a cache that lists an image must not have its own images called unclaimed"
        );

        // 2. The partial-delete shape: index gone, bytes left. Now it names them.
        std::fs::remove_file(root.join("alpine_3_19-abc.ok")).unwrap();
        std::fs::remove_file(root.join("alpine_3_19-abc.image")).unwrap();
        let note = super::unclaimed_cache_note(&root);
        assert!(
            note.contains("1 entry") && note.contains("kern gc --images"),
            "must name the one leftover and the verb that reclaims it: {note}"
        );

        // 3. An empty cache, and a cache that is not there, say nothing.
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        assert_eq!(super::unclaimed_cache_note(&root), "");
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(super::unclaimed_cache_note(&root), "");
    }
}
