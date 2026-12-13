#!/bin/sh
# Fill packaging/homebrew/kern.rb.in for a release and print the formula for the tap
# getkern/homebrew-tap (Formula/kern.rb).
#
#   sh scripts/homebrew-formula.sh v0.63.1 DIR > kern.rb
#
# DIR holds the release's files as `scripts/sign-release.sh` has just checked and signed them (it runs
# this): the two Linux tarballs and the stamped install.sh. Every digest in the formula is computed
# here from those files and from nothing else, so a formula can only name bytes the release keys signed.
set -eu
tag="${1:?usage: scripts/homebrew-formula.sh vX.Y.Z DIR}"
dir="${2:?usage: scripts/homebrew-formula.sh vX.Y.Z DIR}"
case "$tag" in v[0-9]*.[0-9]*.[0-9]*) ;; *) echo "not a release tag: $tag" >&2; exit 2 ;; esac
version="${tag#v}"
here="$(cd "$(dirname "$0")/.." && pwd)"
sum() {
  [ -f "$dir/$1" ] || { echo "homebrew-formula: $dir has no $1" >&2; exit 1; }
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$dir/$1" | cut -d' ' -f1
  else shasum -a 256 "$dir/$1" | cut -d' ' -f1; fi
}
inst="$(sum install.sh)"
lx="$(sum kern-x86_64-unknown-linux-musl.tar.gz)"
la="$(sum kern-aarch64-unknown-linux-musl.tar.gz)"
grep -q "^script_ver=\"${version}\"$" "$dir/install.sh" ||
  { echo "homebrew-formula: $dir/install.sh is not stamped for ${version}" >&2; exit 1; }
sed -e "s/@VERSION@/${version}/g" \
  -e "s/@SHA_INSTALL_SH@/${inst}/g" \
  -e "s/@SHA_LINUX_X86_64@/${lx}/g" \
  -e "s/@SHA_LINUX_AARCH64@/${la}/g" \
  "$here/packaging/homebrew/kern.rb.in"
