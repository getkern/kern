#!/bin/sh
# Everything after `cut-release.sh` pushed the tag, in one command:
#
#   sh scripts/publish-release.sh v0.64.0
#
# 1. waits for the Release workflow on the tag, and stops if it fails;
# 2. signs and publishes the draft (`sign-release.sh`: the release key's password, once);
# 3. updates the Homebrew tap with the formula signed in step 2, and pushes it;
# 4. puts the version and today's date in getkern.dev's structured data and deploys the site
#    (deploy.sh checks the installers' signature and serves the release's own);
# 5. says what is left by hand: the winget pull request and Defender's false-positive form, both of
#    which need the owner's accounts on sites this script does not log into.
#
# Each step says what it did, and a step that fails stops the rest: a site deployed for a release that
# is not published would serve installers that fetch nothing.
#
#   KERN_TAP_DIR    the tap's clone (default: ~/dev/homebrew-tap)
#   KERN_SITE_DIR   the site's folder with deploy.sh (default: ~/dev/getkern.dev)
#   KERN_WAIT_MIN   how long to wait for the Release workflow, in minutes (default: 60)
#
# Run from a clone whose `main` is in step with origin (the one `cut-release.sh` ran in): the site's
# guide is built from it.
set -eu

tag="${1:-}"
case "$tag" in
  v[0-9]*.[0-9]*.[0-9]*) ;;
  *)
    echo "usage: sh scripts/publish-release.sh vX.Y.Z" >&2
    exit 2
    ;;
esac
ver="${tag#v}"
repo="getkern/kern"
here="$(cd "$(dirname "$0")/.." && pwd)"
tap="${KERN_TAP_DIR:-$HOME/dev/homebrew-tap}"
site="${KERN_SITE_DIR:-$HOME/dev/getkern.dev}"
wait_min="${KERN_WAIT_MIN:-60}"
out="${KERN_SIGN_OUT:-$HOME/kern-release-out}/$tag"

die() { printf 'publish-release: %s\n' "$1" >&2; exit 1; }
step() { printf '\n== %s\n' "$1"; }
ok() { printf '   ok  %s\n' "$1"; }

for tool in curl python3 git; do
  command -v "$tool" >/dev/null 2>&1 || die "$tool is not installed"
done
[ -d "$tap/.git" ] || die "no tap clone at $tap (set KERN_TAP_DIR)"
[ -f "$site/deploy.sh" ] || die "no site at $site (set KERN_SITE_DIR)"
git -C "$here" rev-parse -q --verify "refs/tags/$tag" >/dev/null || git -C "$here" fetch -q origin "refs/tags/$tag:refs/tags/$tag" \
  || die "$tag is not a tag here or on origin: run cut-release.sh first"

# ---------------------------------------------------------------- 1. the Release workflow
step "1. the Release workflow on $tag"
# Read without a credential: the repository is public and a run's status is public with it.
deadline=$(( $(date +%s) + wait_min * 60 ))
while :; do
  state="$(curl -fsS --max-time 20 "https://api.github.com/repos/$repo/actions/workflows/release.yml/runs?per_page=20" 2>/dev/null \
    | python3 -I -c 'import json, sys
# The run the tag push started, or a later manual rebuild: a workflow_dispatch is recorded on the
# branch it was started from (main), not on the tag, so it counts when it began after the tag run
# (v0.63.1: the tag run failed at the pentest gate and a dispatch built the draft).
runs = json.load(sys.stdin).get("workflow_runs", [])
pushed = [r for r in runs if r.get("head_branch") == sys.argv[1]]
if not pushed:
    print("none")
    sys.exit()
first = pushed[-1]["created_at"]
later = [r for r in runs if r.get("event") == "workflow_dispatch" and r["created_at"] > first]
r = sorted(pushed + later, key=lambda r: r["created_at"])[-1]
print(r["status"], r.get("conclusion") or "-", r["html_url"])' "$tag" 2>/dev/null || echo "unreadable")"
  case "$state" in
    "completed success "*) ok "the Release workflow finished: ${state##* }"; break ;;
    "completed "*) die "the Release workflow ended ${state#completed }: read it, fix, and rebuild the draft with a workflow_dispatch on $tag" ;;
  esac
  [ "$(date +%s)" -lt "$deadline" ] || die "the Release workflow is still not done after $wait_min minutes ($state)"
  printf '   ..  %s (%s)\n' "${state%% http*}" "$(date +%H:%M)"
  sleep 30
done

# ---------------------------------------------------------------- 2. sign and publish
step "2. sign the draft and publish it"
sh "$here/scripts/sign-release.sh" "$tag" || die "sign-release.sh failed: nothing after it was done"
[ -s "$out/kern.rb" ] || die "sign-release.sh wrote no formula at $out/kern.rb"

# ---------------------------------------------------------------- 3. the tap
step "3. the Homebrew tap"
git -C "$tap" pull -q --ff-only origin main || die "the tap clone at $tap cannot fast-forward to its origin"
mkdir -p "$tap/Formula"
cp "$out/kern.rb" "$tap/Formula/kern.rb"
if [ -z "$(git -C "$tap" status --porcelain Formula/kern.rb)" ]; then
  ok "the tap already has this formula"
else
  git -C "$tap" add Formula/kern.rb
  git -C "$tap" commit -q -m "kern $ver" -- Formula/kern.rb || die "the tap commit was refused"
  git -C "$tap" push -q origin main || die "pushing the tap failed (does the token reach getkern/homebrew-tap?)"
  ok "tap pushed: kern $ver"
fi

# ---------------------------------------------------------------- 4. the site
step "4. getkern.dev"
git -C "$here" pull -q --ff-only origin main || die "$here cannot fast-forward to origin/main, so the guide built from it would be behind"
today="$(date +%F)"
python3 -I - "$site/index.html" "$ver" "$today" <<'PY'
import re, sys
path, ver, today = sys.argv[1:4]
text = open(path, encoding="utf-8").read()
new, a = re.subn(r'("softwareVersion":\s*")[0-9]+\.[0-9]+\.[0-9]+(")', r"\g<1>%s\g<2>" % ver, text)
new, b = re.subn(r'("datePublished":\s*")[0-9]{4}-[0-9]{2}-[0-9]{2}(")', r"\g<1>%s\g<2>" % today, new)
if a != 1 or b != 1:
    sys.exit("index.html: expected one softwareVersion and one datePublished, found %d and %d" % (a, b))
open(path, "w", encoding="utf-8").write(new)
PY
ok "structured data: version $ver, published $today"
KERN_REPO="$here" sh "$site/deploy.sh" || die "deploy.sh failed"
ok "site deployed"

# ---------------------------------------------------------------- 5. by hand
step "5. left by hand"
echo "   winget: a pull request to microsoft/winget-pkgs with $out/winget/"
echo "   Defender: the false-positive form above, with kern-windows-x86_64.exe's sha256"
echo
echo "publish-release: $tag is published, in the tap and on getkern.dev"
