#!/bin/sh
# Fill packaging/homebrew/kern.rb.in for a release tag and print the formula, for the tap repository
# getkern/homebrew-tap (Formula/kern.rb). The SHA-256 is of the tag's source archive as GitHub serves
# it, which is what Homebrew downloads and checks.
#
#   scripts/homebrew-formula.sh v0.61.0 > ../homebrew-tap/Formula/kern.rb
set -eu
tag="${1:?usage: scripts/homebrew-formula.sh vX.Y.Z}"
case "$tag" in v[0-9]*.[0-9]*.[0-9]*) ;; *) echo "not a release tag: $tag" >&2; exit 2 ;; esac
version="${tag#v}"
here="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
curl -fsSL --proto '=https' -o "$tmp" "https://github.com/getkern/kern/archive/refs/tags/${tag}.tar.gz"
sum="$(sha256sum "$tmp" | cut -d' ' -f1)"
sed -e "s/@VERSION@/${version}/g" -e "s/@SHA256@/${sum}/g" "$here/packaging/homebrew/kern.rb.in"
