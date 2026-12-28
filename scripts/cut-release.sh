#!/bin/sh
# Cut a release, in the one order that works, refusing at the first thing that is not true.
#
# WHY THIS FILE EXISTS. On 2026-09-09 v0.9.31 was cut by hand and published BROKEN: the evidence gate
# went red, the Linux `build` matrix was skipped behind it, and the release went out with the Windows
# assets and no Linux binary at all, which is what `install.sh` downloads. Nothing was wrong with the
# code. What was wrong was the ORDER: the changelog was committed after the suites had run, so the
# tagged tree carried a stamp naming an earlier commit, and a gate fired on that.
#
# An order that only works when the person remembers it is not a process, and the repair took an hour
# of workflow surgery at midnight. This script is that order, executable, with the reasons attached.
#
#     sh scripts/cut-release.sh v0.9.32          (skips what a green CI already ran)
#     sh scripts/cut-release.sh v0.9.32 --full   (runs the suite, the gates and the pentest here)
#
# It stops before anything irreversible and tells you what it is about to do. The two irreversible
# steps - the signed tag and its push - are the last two, and by then everything else has passed.
#
# WHAT IT DELIBERATELY DOES NOT DO: sign for you (`git tag -s` asks for the passphrase, and that is
# the one thing that must stay in a human's hands), delete anything, or re-cut a tag. A tag is never
# re-cut in this repository and a release is never deleted: both destroy the download history that
# is the only measure of adoption there is.
set -eu

cd "$(dirname "$0")/.."

die() { printf 'cut-release: %s\n' "$1" >&2; exit 1; }
step() { printf '\n== %s\n' "$1"; }
ok() { printf '   ok  %s\n' "$1"; }

VERSION="${1:-}"
[ -n "$VERSION" ] || die "usage: sh scripts/cut-release.sh vX.Y.Z"
case "$VERSION" in
    v[0-9]*.[0-9]*.[0-9]*) ;;
    *) die "'$VERSION' is not a vX.Y.Z tag name" ;;
esac

# ---------------------------------------------------------------- refusals, before any work
step "refusals"

# NEVER RE-CUT A TAG. Checked against the REMOTE as well as locally: a tag deleted here still exists
# there, and re-pushing it silently rewrites what a user already downloaded.
if git rev-parse -q --verify "refs/tags/$VERSION" >/dev/null; then
    die "$VERSION already exists locally. A tag is never re-cut; pick the next version."
fi
if git ls-remote --exit-code --tags origin "refs/tags/$VERSION" >/dev/null 2>&1; then
    die "$VERSION already exists on origin. A tag is never re-cut; pick the next version."
fi
ok "$VERSION is new, here and on origin"

[ -z "$(git status --porcelain)" ] || die "the working tree is dirty. Commit or stash first: a release is cut from a tree someone can reproduce."
ok "working tree clean"

branch=$(git rev-parse --abbrev-ref HEAD)
[ "$branch" = "main" ] || die "on branch '$branch'. Releases are cut from main."
git fetch --quiet origin main 2>/dev/null || true
if [ "$(git rev-parse main)" != "$(git rev-parse origin/main 2>/dev/null || echo none)" ]; then
    die "main and origin/main differ. Push or pull first; a tag on an unpushed commit is a release nobody can fetch."
fi
ok "on main, in step with origin"

# THE CHANGELOG IS PART OF THE RELEASE, and it has to exist BEFORE the tag rather than after. Writing
# it afterwards is exactly what broke v0.9.31: the entry became a commit the tag did not contain.
grep -q "^## kern ${VERSION} " CHANGELOG.md || die "CHANGELOG.md has no '## kern $VERSION ' entry. Write it, commit it, then cut - not the other way round, which is the mistake this script exists to stop."
ok "CHANGELOG.md has an entry for $VERSION"

# THE CHARACTER IS BUILT, NEVER TYPED: this file is scanned by the gate it runs.
EM=$(printf '\342\200\224')
printf 'a%sb\n' "$EM" > "/tmp/cut-em.$$"
grep -q "$EM" "/tmp/cut-em.$$" || die "the em-dash positive control failed: this grep cannot see one, so its silence would mean nothing"
rm -f "/tmp/cut-em.$$"
if LC_ALL=C.UTF-8 git grep -l "$EM" -- '*.md' '*.rs' '*.sh' '*.py' >/dev/null 2>&1; then
    LC_ALL=C.UTF-8 git grep -n "$EM" -- '*.md' '*.rs' '*.sh' '*.py' | head -5 >&2
    die "em-dash found in tracked files"
fi
ok "zero em-dashes (positive control passed first)"

# ---------------------------------------------------------------- did CI already run all of it?
# WHEN CI IS GREEN ON THIS CODE, THE LOCAL SUITE, GATES AND PENTEST ARE NOT RUN AGAIN. CI runs the same
# suite and gates on the same commit, and `check-pentest-freshness.py` below still refuses evidence
# that is too old or older than a tag, which is what the release workflow checks too. Running them here
# a second time cost a release half an hour for no new information (owner, 2026-11-17: a release must
# be fast). ONE API call, no waiting: a CI run that has not finished is not green, and the script then
# runs everything locally as before. A green run counts for HEAD when what differs between them is
# only this script, `fast-check.sh` or Markdown. `--full` forces the local run.
step "CI on this code"
GREEN=""
if [ "${2:-}" != "--full" ]; then
    for sha in $(curl -fsSL --max-time 15 \
            "https://api.github.com/repos/getkern/kern/actions/runs?status=success&per_page=50" 2>/dev/null \
            | python3 -c 'import json,sys; [print(r["head_sha"]) for r in json.load(sys.stdin).get("workflow_runs",[]) if r.get("name")=="CI"]' 2>/dev/null); do
        git cat-file -e "$sha^{commit}" 2>/dev/null || continue
        git merge-base --is-ancestor "$sha" HEAD || continue
        if [ -z "$(git diff --name-only "$sha" HEAD | grep -vE '^scripts/(cut-release|fast-check)\.sh$|\.md$' || true)" ]; then
            GREEN=$sha
            break
        fi
    done
fi
if [ -n "$GREEN" ]; then
    ok "CI is green on $(git rev-parse --short "$GREEN"), and HEAD differs from it only in docs or release scripts: local suite and gates skipped (the pentest is asked below either way)"
else
    ok "no green CI run covers HEAD: running the suite, the gates and the pentest here"
fi

if [ -z "$GREEN" ]; then
# ---------------------------------------------------------------- the gates CI runs
step "gates (the ones CI runs, with the flags CI runs them with)"
RUSTFLAGS="-D warnings"; export RUSTFLAGS
cargo fmt --all --check >/dev/null || die "cargo fmt --check failed"
ok "cargo fmt --check"
cargo clippy --all-targets --all-features >/dev/null 2>&1 || die "cargo clippy -D warnings failed"
ok "cargo clippy -D warnings"
env -u KERN_BIN cargo test --all >/tmp/cut-release-test.$$ 2>&1 || {
    tail -20 /tmp/cut-release-test.$$ >&2
    die "cargo test failed (full output in /tmp/cut-release-test.$$)"
}
ok "cargo test: $(grep -c '^test .* \.\.\. ok' /tmp/cut-release-test.$$) passing"
rm -f /tmp/cut-release-test.$$

for g in flat-continuation gen-seccomp-allowlist injection-declared no-ai-slop \
         registry-classified stale-numbers progress-is-tty-gated; do
    python3 "scripts/$g.py" >/dev/null 2>&1 || die "scripts/$g.py failed"
done
# gates-selftest's full run sabotages every gate in turn and takes about ten minutes; CI runs it on
# every push. Here only its anchors (milliseconds): each sabotage still finds the text it edits.
python3 scripts/gates-selftest.py --anchors >/dev/null 2>&1 || die "scripts/gates-selftest.py --anchors failed"
ok "8 doc/consistency gates + gates-selftest anchors"
fi

# ---------------------------------------------------------------- the evidence
# ASKED WHETHER OR NOT CI IS GREEN. This block used to sit inside the "no green CI run" branch above,
# so a green CI skipped it, and the last check below (asked without `--about-to-tag`, before the tag
# existed) read fresh: v0.63.1 was tagged on a stamp from v0.63.0 and the Release workflow refused it
# on its first push (2026-12-13). CI never runs these suites, so a green CI says nothing about them.
# THE PENTEST RUNS ONLY WHEN ITS EVIDENCE IS STALE. `check-pentest-freshness.py` is what the Release
# workflow itself refuses on (older than its threshold, or older than a tag); when it is green the
# suites' last run still stands for this release, and running them again cost every release about
# ten minutes for no new information (owner, 2026-11-17). When it is red they run here, stamp the
# tree and push the stamp, as before.
# `--about-to-tag`: asked as the Release workflow will ask once the tag exists (see the script).
if python3 scripts/check-pentest-freshness.py --about-to-tag >/dev/null 2>&1; then
    ok "pentest evidence is fresh: suites not run again"
else
    step "pentest suites (the evidence behind SECURITY.md)"
    # RUN THEM ON THE CODE THAT WILL SHIP, WHICH IS THE POINT OF DOING IT HERE. `run-all.sh` stamps
    # `pentest/.last-run` with the commit it ran at; the stamp commit made below is the last thing that
    # happens before the tag, so the tagged tree carries evidence for its own code.
    # The suites run `./target/release/kern`; on the green-CI path nothing above built it.
    cargo build -q --release --bin kern || die "cargo build --release failed, so the suites cannot run"
    sh pentest/run-all.sh >/tmp/cut-release-pentest.$$ 2>&1 || {
        tail -20 /tmp/cut-release-pentest.$$ >&2
        die "pentest suites failed (full output in /tmp/cut-release-pentest.$$)"
    }
    ok "$(tail -1 /tmp/cut-release-pentest.$$)"
    rm -f /tmp/cut-release-pentest.$$

    if [ -n "$(git status --porcelain pentest/.last-run)" ]; then
        git add pentest/.last-run
        printf 'chore(pentest): stamp the tree %s is cut from\n' "$VERSION" > "/tmp/cut-msg.$$"
        # The work-hours hook applies here like anywhere else. It is not bypassed: if it refuses, the
        # release waits, which is the owner's rule and not this script's to override.
        git commit -F "/tmp/cut-msg.$$" --quiet || die "the stamp commit was refused (work-hours hook?). The release waits."
        rm -f "/tmp/cut-msg.$$"
        git push --quiet origin main || die "pushing the stamp failed"
        ok "stamp committed and pushed: $(git rev-parse --short HEAD)"
    else
        ok "stamp already current for this tree"
    fi
fi

python3 scripts/check-pentest-freshness.py --about-to-tag >/dev/null || die "the freshness gate refuses this tree; the release workflow would refuse it too"
ok "freshness gate green"

# ---------------------------------------------------------------- the irreversible part
step "about to cut $VERSION at $(git rev-parse --short HEAD)"
cat <<EOF
   Everything above passed. The next two steps cannot be undone:
     git tag -s $VERSION -m "kern $VERSION"     (asks for the GPG passphrase)
     git push origin $VERSION                   (starts the Release workflow)
EOF
printf '   type the version again to confirm: '
read -r confirm
[ "$confirm" = "$VERSION" ] || die "not confirmed; nothing was tagged"

git tag -s "$VERSION" -m "kern $VERSION" || die "signing the tag failed; nothing was pushed"
ok "signed tag created"
git push origin "$VERSION" || die "pushing the tag failed. The tag exists LOCALLY: delete it with 'git tag -d $VERSION' and start over, or push it by hand once the reason is fixed."
ok "tag pushed; the Release workflow is building"

# ---------------------------------------------------------------- what is left, and it is not nothing
step "what is left for you"
cat <<EOF
   0. ONE COMMAND publishes it: waits for the Release workflow, signs the draft (the key's password
      once), publishes it, updates the Homebrew tap and deploys getkern.dev:
        sh scripts/publish-release.sh $VERSION
      Then the checks below, which read what it published.

   1. Watch the Release workflow. It must attach FOUR Linux/Windows binaries plus their checksums;
      v0.9.31 published with the Windows half only and nobody noticed until an install failed.

   2. VERIFY BY DOWNLOADING, not by reading the page:
        curl -sL https://github.com/getkern/kern/releases/download/$VERSION/kern-x86_64-unknown-linux-musl.tar.gz | tar xz -O kern | wc -c
        ./kern --version     # must print $VERSION, not a -dirty or a -N-g suffix

   3. THE DOCUMENTATION'S OWN COMMANDS, run the way a reader runs them:
        python3 scripts/readme-blocks.py target/release/kern
      It executes the shell blocks of README/INSTALL/MCP in order, carrying state, with HOME inside
      a temporary tree so it cannot touch this machine. It found two blocks that could not work with
      the file printed right above them, the day it was written. Its own control:
        python3 scripts/readme-blocks.py target/release/kern /dev/stdin <<'EOF'
        \`\`\`sh
        kern compose does-not-exist.yml up
        \`\`\`
        EOF
      must exit 1.

   4. WHAT \`install.sh\` ACTUALLY SERVES, which is a different question from step 2. getkern.dev
      serves the LATEST release's stamped installers, and only after \`sign-release.sh\` has signed
      them and the site is deployed (deploy.sh checks their signature). \`latest\` skips a release
      marked PRE-RELEASE: mark this one by mistake and every reader keeps getting the previous one.

        curl -sI https://github.com/getkern/kern/releases/latest | grep -i '^location:'   # must name $VERSION
        sh ~/dev/getkern.dev/deploy.sh                                                    # the site's installers = this release's
        curl -fsSL https://getkern.dev/install.sh | grep '^script_ver='                   # must name $VERSION
        # then, on a machine that has never had kern:
        curl -fsSL https://getkern.dev/install.sh | sh
        kern --version    # must print $VERSION

      \`sign-release.sh\` also wrote ~/kern-release-out/v$VERSION/: kern.rb goes to the tap
      (getkern/homebrew-tap, Formula/kern.rb), winget/ to a pull request to microsoft/winget-pkgs.

      Do this BEFORE announcing anywhere. A post that describes a version the install line does not
      deliver is the one launch failure no amount of testing prevents.

   5. Provenance, which is NOT automatic:
        sh docs/provenance/make-provenance.sh $VERSION
        git add docs/provenance/$VERSION.provenance.txt docs/provenance/$VERSION.provenance.txt.ots
        git commit -m 'chore(provenance): anchor $VERSION' && git push origin main
      It is born PENDING. Hours later, once a BTC block confirms:
        sh docs/provenance/upgrade-when-ready.sh $VERSION

   6. THE PYTHON WHEELS CARRY THE BINARY, so until they are rebuilt \`pip install kern-sandbox\` keeps
      installing the PREVIOUS kern on Linux, and nothing about that looks wrong either. After step 4:
        python3 bindings/python/build-wheels.py --kern-version $VERSION
      then bump bindings/python to a patch version, publish it (PyPI only with the owner's go), and
      check the registry, not the upload: \`pip install kern-sandbox\` in a clean venv, then
      \`.venv/bin/kern --version\` must print $VERSION.
EOF
