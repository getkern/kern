#!/bin/sh
# Build the .deb and .rpm packages of a release from its static Linux tarballs.
#
#   sh scripts/build-packages.sh 0.63.1 ASSETS_DIR OUT_DIR
#
# ASSETS_DIR holds kern-x86_64-unknown-linux-musl.tar.gz and kern-aarch64-unknown-linux-musl.tar.gz,
# each with its .sha256 (checked here). OUT_DIR receives, each with a .sha256:
#   kern_<ver>_amd64.deb  kern_<ver>_arm64.deb  kern-<ver>-1.x86_64.rpm  kern-<ver>-1.aarch64.rpm
#
# The binary is the release's own, byte for byte (static, so one package fits every distribution
# of that architecture). Both packages put it at /usr/bin/kern, where `kern self-update` leaves it to
# the package manager. The .deb also installs kern's AppArmor profile (packaging/apparmor/kern: one
# permission, `userns`, nothing confined) and loads it, because on Ubuntu 23.10 and later no box can
# start without it; where AppArmor is off or older than the profile's ABI the install goes on and
# says so. Needs dpkg-deb and rpmbuild (the release runner installs `rpm`).
set -eu
umask 022

ver="${1:?usage: build-packages.sh X.Y.Z ASSETS_DIR OUT_DIR}"
ver="${ver#v}"
assets="${2:?usage: build-packages.sh X.Y.Z ASSETS_DIR OUT_DIR}"
out="${3:?usage: build-packages.sh X.Y.Z ASSETS_DIR OUT_DIR}"
case "$ver" in
  [0-9]*.[0-9]*.[0-9]*) ;;
  *) echo "build-packages: not a release version: $ver" >&2; exit 2 ;;
esac
for t in dpkg-deb rpmbuild sha256sum tar; do
  command -v "$t" >/dev/null 2>&1 || { echo "build-packages: $t is not installed" >&2; exit 1; }
done
root="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT INT TERM

summary="Rootless container runtime and sandbox for AI agents"
describe="kern runs OCI containers and untrusted code under kernel-enforced isolation, rootless and
without a daemon: docker-compose files, Python and Node sandboxes for agents, a browser for agents,
and NVIDIA GPUs."

# The release's binary for one target, checked against its .sha256.
unpack() {
  t="kern-$1.tar.gz"
  if [ ! -f "$assets/$t" ] || [ ! -f "$assets/$t.sha256" ]; then
    echo "build-packages: $t or its .sha256 is missing" >&2; exit 1
  fi
  want="$(awk '{print $1}' "$assets/$t.sha256")"
  got="$(sha256sum "$assets/$t" | awk '{print $1}')"
  [ "$want" = "$got" ] || { echo "build-packages: $t does not match its .sha256" >&2; exit 1; }
  rm -rf "${work:?}/bin"
  mkdir -p "$work/bin"
  tar -C "$work/bin" -xzf "$assets/$t" kern
  [ -x "$work/bin/kern" ] || { echo "build-packages: $t has no kern" >&2; exit 1; }
}

deb() {
  target="$1"; darch="$2"
  unpack "$target"
  d="$work/deb-$darch"
  rm -rf "$d"
  mkdir -p "$d/DEBIAN" "$d/usr/bin" "$d/usr/share/doc/kern" "$d/usr/share/kern"
  install -m755 "$work/bin/kern" "$d/usr/bin/kern"
  install -m644 "$root/LICENSE" "$d/usr/share/doc/kern/copyright"
  install -m644 "$root/packaging/apparmor/kern" "$d/usr/share/kern/apparmor-profile"
  size="$(du -sk "$d/usr" | awk '{s += $1} END {print s}')"
  cat > "$d/DEBIAN/control" <<EOF
Package: kern
Version: $ver
Architecture: $darch
Maintainer: kern <hello@getkern.dev>
Installed-Size: $size
Recommends: passt, uidmap
Section: admin
Priority: optional
Homepage: https://getkern.dev
Description: $summary
$(printf '%s\n' "$describe" | sed 's/^/ /')
EOF
  cat > "$d/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
# kern's AppArmor profile grants one permission, `userns`, and confines nothing: without it, on
# Ubuntu 23.10 and later no box can start. It is put in /etc/apparmor.d ONLY where this machine's
# apparmor_parser reads it: AppArmor 3 (Ubuntu 22.04, Debian 12) does not know its ABI 4.0, and a
# profile it cannot read there would be read again at every boot. Never fails the install.
# A /etc/apparmor.d/kern this package did not put there (the README's step, done by hand) is left as
# it is: it is the one a kern in ~/.local/bin starts with. /var/lib/kern/apparmor-profile marks ours.
prof=/usr/share/kern/apparmor-profile
mark=/var/lib/kern/apparmor-profile
if [ "$1" = configure ] && command -v apparmor_parser >/dev/null 2>&1; then
  if [ -f /etc/apparmor.d/kern ] && [ ! -f "$mark" ]; then
    echo "kern: /etc/apparmor.d/kern is already there and is left as it is"
  elif apparmor_parser -Q -K "$prof" >/dev/null 2>&1; then
    cp "$prof" /etc/apparmor.d/kern
    mkdir -p /var/lib/kern && : > "$mark"
    if [ -d /sys/kernel/security/apparmor ] && apparmor_parser -r -W /etc/apparmor.d/kern >/dev/null 2>&1; then
      echo "kern: AppArmor profile loaded (/etc/apparmor.d/kern: lets kern make its user namespaces)"
    fi
  else
    echo "kern: this AppArmor predates kern's profile, which was not installed; kern doctor says whether it is needed"
  fi
fi
echo "kern: next: kern doctor"
exit 0
EOF
  cat > "$d/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
# The profile the postinst put in /etc/apparmor.d is unloaded and removed with the package.
# (Additions of one's own belong in /etc/apparmor.d/local/kern, which the profile includes.)
# Only the one it put there (marked by /var/lib/kern/apparmor-profile); one made by hand stays.
if { [ "$1" = remove ] || [ "$1" = purge ]; } && [ -f /var/lib/kern/apparmor-profile ]; then
  if [ -f /etc/apparmor.d/kern ] && command -v apparmor_parser >/dev/null 2>&1 &&
    [ -d /sys/kernel/security/apparmor ]; then
    apparmor_parser -R /etc/apparmor.d/kern >/dev/null 2>&1 || true
  fi
  rm -f /etc/apparmor.d/kern /var/lib/kern/apparmor-profile
  rmdir /var/lib/kern 2>/dev/null || true
fi
exit 0
EOF
  chmod 755 "$d/DEBIAN/postinst" "$d/DEBIAN/postrm"
  f="kern_${ver}_${darch}.deb"
  dpkg-deb --root-owner-group --build "$d" "$out/$f" >/dev/null
  (cd "$out" && sha256sum "$f" > "$f.sha256")
  echo "built $f"
}

rpm_pkg() {
  target="$1"; rarch="$2"
  unpack "$target"
  r="$work/rpm-$rarch"
  rm -rf "$r"
  mkdir -p "$r/SOURCES" "$r/SPECS" "$r/BUILD" "$r/RPMS" "$r/SRPMS"
  cp "$work/bin/kern" "$r/SOURCES/kern"
  cp "$root/LICENSE" "$r/SOURCES/LICENSE"
  cat > "$r/SPECS/kern.spec" <<EOF
Name: kern
Version: $ver
Release: 1
Summary: $summary
License: Apache-2.0
URL: https://getkern.dev
Recommends: passt
Recommends: shadow-utils
%global debug_package %{nil}
%global __strip /bin/true
%global _build_id_links none

%description
$describe

%install
install -D -m755 %{_sourcedir}/kern %{buildroot}/usr/bin/kern
install -D -m644 %{_sourcedir}/LICENSE %{buildroot}/usr/share/licenses/kern/LICENSE

%files
/usr/bin/kern
%license /usr/share/licenses/kern/LICENSE

%post
echo "kern: next: kern doctor"
EOF
  rpmbuild --quiet --define "_topdir $r" --target "$rarch" -bb "$r/SPECS/kern.spec" >/dev/null 2>&1 ||
    rpmbuild --define "_topdir $r" --target "$rarch" -bb "$r/SPECS/kern.spec"
  f="kern-${ver}-1.${rarch}.rpm"
  cp "$r/RPMS/$rarch/$f" "$out/$f"
  (cd "$out" && sha256sum "$f" > "$f.sha256")
  echo "built $f"
}

deb x86_64-unknown-linux-musl amd64
deb aarch64-unknown-linux-musl arm64
rpm_pkg x86_64-unknown-linux-musl x86_64
rpm_pkg aarch64-unknown-linux-musl aarch64
