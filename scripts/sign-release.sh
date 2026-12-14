#!/bin/sh
# Sign a release's assets, attach the signatures, and publish it. The OWNER runs this, on the machine
# that holds the release key: the key never leaves it, and minisign asks for its password once for
# the whole release.
#
#   sh scripts/sign-release.sh v0.52.0
#
# The release workflow leaves a new release as a DRAFT, so nothing is public before it is signed.
# This script finds the draft (or a published release, to re-sign one), and for each asset - the two
# Linux tarballs, the Windows shim, the WSL rootfs and the SBOM (`kern.spdx.json`, target `sbom`, so
# its signature can never be taken for a binary's) - downloads it, checks it against the release's
# own .sha256, signs it with the trusted comment `kern self-update`, install.sh and install.ps1 read
# (`kern-release v1 version=X.Y.Z target=T file=F`), verifies the signature with the public keys, and
# uploads `<file>.minisig` (replacing an older one of the same name). When every file is signed, a
# draft is published. With GitHub's immutable releases on, nothing can be changed after that.
#
#   KERN_SIGN_KEY         the secret key (default: ~/kern-keys/kern-release.key)
#   KERN_SIGN_NO_PUBLISH  set to 1 to sign and leave the draft a draft
#
# Needs minisign, curl, sha256sum, python3, and a GitHub credential in git's credential helper.
set -eu

tag="${1:-}"
case "$tag" in
  v[0-9]*.[0-9]*.[0-9]*) ;;
  *)
    echo "usage: sh scripts/sign-release.sh vX.Y.Z" >&2
    exit 2
    ;;
esac
ver="${tag#v}"
repo="getkern/kern"
key="${KERN_SIGN_KEY:-$HOME/kern-keys/kern-release.key}"
# The same two keys as RELEASE_KEYS in crates/kern-cli/src/selfupdate.rs and install.sh; a unit test
# there fails if the three disagree.
KERN_RELEASE_KEYS="RWSuYG/qtD8AV5p5IzIqfRuCwh5eJlT7ed5+7lVKrgILE1qvIpPGv+Ej RWRLQt2lFPXXsC0g2+1SPfSmOdjpxJ/f+t5DU+xPOaRNjElnisOR0Uo3"

for tool in minisign curl sha256sum python3 git; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "sign-release: $tool is not installed" >&2
    exit 1
  }
done
[ -f "$key" ] || {
  echo "sign-release: no secret key at $key (set KERN_SIGN_KEY)" >&2
  exit 1
}

work="$(mktemp -d)"
chmod 700 "$work"

# ONE PASSWORD FOR THE WHOLE RELEASE. Each file is signed with its own trusted comment (target and file
# name), so they cannot share one `minisign -S` call, and the encrypted key asked for its password once
# per file: 16 times for 0.63.1. The password is asked once here instead, to unlock a COPY of the key
# in a directory only this user can read, on the runtime tmpfs (RAM) where there is one, and every
# file is signed with that copy (`-W`). The copy is deleted when the script ends, by error, by Ctrl-C or
# normally; the key file itself is never changed.
unlocked_dir="$(mktemp -d "${XDG_RUNTIME_DIR:-/tmp}/kern-sign.XXXXXX")"
chmod 700 "$unlocked_dir"
unlocked="$unlocked_dir/release.key"
trap 'rm -rf "$work"; rm -f -- "$unlocked"; rmdir -- "$unlocked_dir" 2>/dev/null' EXIT
trap 'exit 130' INT TERM HUP
(umask 077 && cp "$key" "$unlocked")
echo "sign-release: the release key's password, once for every file:"
minisign -C -W -s "$unlocked" >/dev/null || {
  echo "sign-release: the key did not open (wrong password?): nothing was signed" >&2
  exit 1
}
release_key="$key"
key="$unlocked"

# The credential goes in a header FILE, not on a command line where `ps` would show it.
token="$(printf 'protocol=https\nhost=github.com\nusername=realexhub\n\n' | git credential fill 2>/dev/null | sed -n 's/^password=//p')"
[ -n "$token" ] || {
  echo "sign-release: git's credential helper has no GitHub credential for realexhub" >&2
  exit 1
}
printf 'Authorization: token %s\n' "$token" >"$work/auth"
chmod 600 "$work/auth"
unset token
api() { curl -fsS -H @"$work/auth" -H "Accept: application/vnd.github+json" "$@"; }

# A DRAFT IS NOT FOUND BY TAG (`releases/tags/<tag>` answers only published ones), so the list is
# read, which includes drafts for a caller with write access.
api "https://api.github.com/repos/$repo/releases?per_page=100" >"$work/releases.json"
python3 -I -c 'import json,sys
hits = [r for r in json.load(open(sys.argv[1])) if r.get("tag_name") == sys.argv[2]]
if len(hits) != 1:
    sys.exit(1)
json.dump(hits[0], open(sys.argv[3], "w"))' "$work/releases.json" "$tag" "$work/release.json" || {
  echo "sign-release: no single release (draft or published) for $tag on $repo" >&2
  exit 1
}
release_id="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["id"])' "$work/release.json")"

draft="$(python3 -I -c 'import json,sys; print(1 if json.load(open(sys.argv[1]))["draft"] else 0)' "$work/release.json")"

# The id of an asset of this release by name, or nothing.
asset_id() {
  python3 -I -c 'import json,sys
for a in json.load(open(sys.argv[1])).get("assets", []):
    if a["name"] == sys.argv[2]:
        print(a["id"])' "$work/release.json" "$1"
}

# Download an asset through the API: a draft's assets have no public URL.
fetch() {
  id="$(asset_id "$1")"
  [ -n "$id" ] || {
    echo "sign-release: $tag has no asset $1: not signing" >&2
    exit 1
  }
  curl -fsSL -H @"$work/auth" -H "Accept: application/octet-stream" \
    "https://api.github.com/repos/$repo/releases/assets/$id" -o "$2"
}

# THE INSTALLERS AND THE PACKAGES (from 0.63.1 on): install.sh and install.ps1 carry the release's
# digests, written by the release workflow (scripts/stamp-installers.py), and getkern.dev serves them
# after checking their signature. An older release has none of them and is signed as before.
extras=""
if [ -n "$(asset_id install.sh)" ]; then
  extras=1
fi

# Every digest a stamped installer carries must be the digest of the file just downloaded and checked
# here, and its version this release's: an installer is signed only if it promises these bytes.
check_stamp() {
  python3 -I - "$1" "$ver" "$work" <<'PY'
import hashlib, os, re, sys
path, ver, work = sys.argv[1:4]
text = open(path, encoding="utf-8").read()
lines = text.split("\n")
b = [i for i, l in enumerate(lines) if l.strip().endswith("@@KERN-STAMP-BEGIN@@")]
e = [i for i, l in enumerate(lines) if l.strip().endswith("@@KERN-STAMP-END@@")]
if len(b) != 1 or len(e) != 1:
    sys.exit("%s: no single stamp block" % path)
block = "\n".join(lines[b[0] + 1:e[0]])
vm = re.search(r"""(?:script_ver="|\$KernScriptVer = ')([0-9.]+)["']""", block)
if not vm or vm.group(1) != ver:
    sys.exit("%s: stamped for %s, not %s" % (path, vm.group(1) if vm else "no version", ver))
pairs = re.findall(r"([0-9a-f]{64})  (kern-[A-Za-z0-9_.-]+)", block)
pairs += [(d, n) for n, d in re.findall(r"'(kern-[A-Za-z0-9_.-]+)' = '([0-9a-f]{64})'", block)]
if not pairs:
    sys.exit("%s: the stamp carries no digest" % path)
for digest, name in pairs:
    f = os.path.join(work, name)
    if not os.path.isfile(f):
        sys.exit("%s: stamps %s, which is not among the files signed here" % (path, name))
    got = hashlib.sha256(open(f, "rb").read()).hexdigest()
    if got != digest:
        sys.exit("%s: stamps %s as %s, the release's file is %s" % (path, name, digest, got))
print("   stamp checked: %d digests, version %s" % (len(pairs), ver))
PY
}

# file and the target its signed comment names
set -- \
  "kern-x86_64-unknown-linux-musl.tar.gz x86_64-unknown-linux-musl" \
  "kern-aarch64-unknown-linux-musl.tar.gz aarch64-unknown-linux-musl" \
  "kern-windows-x86_64.exe x86_64-pc-windows-gnu" \
  "kern-wsl-rootfs.tar.gz x86_64-wsl-rootfs" \
  "kern.spdx.json sbom"
if [ -n "$extras" ]; then
  set -- "$@" \
    "kern_${ver}_amd64.deb x86_64-deb" \
    "kern_${ver}_arm64.deb aarch64-deb" \
    "kern-${ver}-1.x86_64.rpm x86_64-rpm" \
    "kern-${ver}-1.aarch64.rpm aarch64-rpm" \
    "install.sh installer" \
    "install.ps1 installer" \
    "uninstall.ps1 installer"
  # uninstall.sh from 0.63.3 on.
  if [ -n "$(asset_id uninstall.sh)" ]; then set -- "$@" "uninstall.sh installer"; fi
fi
for pair in "$@"; do
  file="${pair%% *}"
  target="${pair#* }"
  echo "== $file"
  fetch "$file" "$work/$file"
  fetch "$file.sha256" "$work/$file.sha256"
  want="$(awk '{print $1}' "$work/$file.sha256")"
  got="$(sha256sum "$work/$file" | awk '{print $1}')"
  [ "$want" = "$got" ] || {
    echo "sign-release: $file does not match its .sha256 ($got, release says $want): not signing" >&2
    exit 1
  }
  case "$file" in
    install.sh | install.ps1)
      check_stamp "$work/$file" || {
        echo "sign-release: $file does not carry this release's digests: not signing" >&2
        exit 1
      }
      ;;
  esac
  comment="kern-release v1 version=$ver target=$target file=$file"
  minisign -S -W -s "$key" -m "$work/$file" -x "$work/$file.minisig" -t "$comment" >/dev/null
  ok=""
  for pub in $KERN_RELEASE_KEYS; do
    if minisign -V -q -P "$pub" -m "$work/$file" -x "$work/$file.minisig" >/dev/null 2>&1; then
      ok=1
    fi
  done
  [ -n "$ok" ] || {
    echo "sign-release: the signature does not verify with either release public key: is $release_key the release key?" >&2
    exit 1
  }
  grep -qxF "trusted comment: $comment" "$work/$file.minisig" || {
    echo "sign-release: the signed comment is not the release statement" >&2
    exit 1
  }
  # Replace an older signature of the same name: GitHub refuses a second asset with one name.
  old_id="$(asset_id "$file.minisig")"
  if [ -n "$old_id" ]; then
    api -X DELETE "https://api.github.com/repos/$repo/releases/assets/$old_id" >/dev/null
  fi
  api -X POST -H "Content-Type: application/octet-stream" --data-binary @"$work/$file.minisig" \
    "https://uploads.github.com/repos/$repo/releases/$release_id/assets?name=$file.minisig" >/dev/null
  echo "   signed and attached: $file.minisig"
done

# THE HOMEBREW FORMULA AND THE WINGET MANIFEST, from the files just checked and signed: their
# digests come from nowhere else. Written for the owner to publish (the tap repository, and a pull
# request to microsoft/winget-pkgs after review); nothing is sent from here.
if [ -n "$extras" ]; then
  out="${KERN_SIGN_OUT:-$HOME/kern-release-out}/$tag"
  mkdir -p "$out"
  sh "$(dirname "$0")/homebrew-formula.sh" "$tag" "$work" > "$out/kern.rb"
  python3 -I "$(dirname "$0")/winget-manifest.py" "$ver" "$work/kern-windows-x86_64.exe" "$out/winget"
  echo "written for publishing: $out/kern.rb (tap: Formula/kern.rb), $out/winget/ (winget-pkgs)"
fi

if [ "$draft" = 1 ]; then
  if [ "${KERN_SIGN_NO_PUBLISH:-}" = 1 ]; then
    echo "done: $tag is signed and still a draft (KERN_SIGN_NO_PUBLISH=1)"
    exit 0
  fi
  api -X PATCH -H "Content-Type: application/json" --data '{"draft":false}' \
    "https://api.github.com/repos/$repo/releases/$release_id" >/dev/null
  echo "published: $tag"
fi
echo "done: $tag is installable by \`kern self-update\`"
# kern.exe carries no Authenticode signature, and Defender has removed it before. Microsoft analyses a
# submitted file as a false positive for free; it takes the owner's Microsoft account, so it is said
# here rather than done.
exe_sha="$(sha256sum "$work/kern-windows-x86_64.exe" | awk '{print $1}')"
echo
echo "Windows: submit kern-windows-x86_64.exe as a false positive (free):"
echo "  https://www.microsoft.com/en-us/wdsi/filesubmission"
echo "  file sha256: $exe_sha"

