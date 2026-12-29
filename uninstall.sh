#!/bin/sh
# kern uninstaller for Linux and macOS: the same as `kern uninstall`, for when `kern` itself is not at
# hand (not on PATH, or from a release older than a Mac `kern uninstall`).
#
#   curl -fsSL https://getkern.dev/uninstall.sh | sh              # shows what it would remove
#   curl -fsSL https://getkern.dev/uninstall.sh | sh -s -- --yes   # removes it
#
# A DRY RUN by default, as `kern uninstall` and uninstall.ps1 are. On Linux it runs the kern binary's
# own `kern uninstall` (which knows every path kern made, a package's binary included); on a Mac, the
# block below, which is also the Mac `kern`'s `kern uninstall`. On Windows: uninstall.ps1.
set -u

# >>> kern_mac_uninstall: the same block in install.sh (the Mac `kern`) and uninstall.sh, byte for byte
# (tests/installer/mac-uninstall-block.sh compares them). `kern uninstall` on a Mac: what kern put on
# this Mac, the Lima VM first. A DRY RUN unless --yes, as on Linux. Only paths kern made are named:
# in ~/.kern the files the installer and the Mac `kern` write (anything else there is left, and the
# folder with it), the `kern` commands that carry kern's own header, Lima only when kern downloaded it.
kern_mac_uninstall() {
  how=$1; shift
  yes=
  for a in "$@"; do
    case $a in
      --yes | -y | --force) yes=1 ;;
      --keep-images)
        echo "kern: uninstall: on a Mac the images are inside the Lima VM, and removing kern deletes the VM; --keep-images cannot keep them" >&2
        return 2 ;;
      *) echo "kern: uninstall: unknown argument \"$a\" - it takes --yes" >&2; return 2 ;;
    esac
  done
  vm="${KERN_VM:-kern}"
  lh="${LIMA_HOME:-$HOME/.lima}"
  PATH="$HOME/.kern/lima/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"
  kc="$HOME/Library/Keychains/login.keychain-db"
  n=0
  item() { n=$((n + 1)); printf '  %9s  %s  %s\n' "$1" "$2" "$3"; }
  size() { du -sk "$1" 2>/dev/null | awk '{ k = $1; if (k >= 1048576) printf "%.1f GB", k / 1048576; else if (k >= 1024) printf "%.0f MB", k / 1024; else printf "%d kB", k }'; }
  # The Mac `kern` commands: a file is kern's when its second line is the header install.sh writes.
  shims=
  # (Homebrew's is ~/.kern/brew/kern, removed with that folder, listed below.)
  for f in "${KERN_INSTALL_DIR:-$HOME/.local/bin}/kern"; do
    [ -f "$f" ] && sed -n 2p "$f" 2>/dev/null | grep -q '^# kern on macOS: runs kern inside the Lima VM' &&
      shims="$shims $f"
  done
  # HOMEBREW IS THE MAC'S, NOT THIS HOME'S: the package counts only when this home ran it (~/.kern/brew).
  # Another user's (or a test home's) uninstall must not remove it for everyone.
  brewed=
  if [ -d "$HOME/.kern/brew" ] && command -v brew >/dev/null 2>&1 &&
    brew list --versions getkern/tap/kern >/dev/null 2>&1; then brewed=1; fi
  vmdir=
  [ -d "$lh/$vm" ] && vmdir="$lh/$vm"
  # A RUNNING BOX IS REFUSED, as on Linux: deleting the VM would end it with nothing said.
  if [ -n "$vmdir" ] && p=$(cat "$vmdir/ha.pid" 2>/dev/null) && kill -0 "$p" 2>/dev/null &&
    command -v limactl >/dev/null 2>&1; then
    live=$(limactl shell "$vm" /usr/local/bin/kern ps --format '{{.Name}}' 2>/dev/null </dev/null | tr '\n' ' ')
    if [ -n "${live% }" ]; then
      echo "kern: uninstall: box(es) still running in the VM (${live% }) - stop them first: kern stop --all" >&2
      return 1
    fi
  fi
  ca=
  [ -f "$kc" ] && security find-certificate -c "kern local CA" "$kc" >/dev/null 2>&1 && ca=1
  dlink=
  [ "$(readlink "$HOME/.local/bin/docker" 2>/dev/null)" = "$HOME/.kern/docker-cli/docker" ] && dlink=1
  zp="$HOME/.zprofile"
  zline=
  [ -f "$zp" ] && grep -q '# kern compat$' "$zp" && zline=1
  dctx=
  command -v docker >/dev/null 2>&1 && docker context inspect kern >/dev/null 2>&1 && dctx=1
  # The Ubuntu image Lima keeps in its cache, by the URL install.sh gave it: only that entry.
  case "$(uname -m)" in arm64) iarch=arm64 ;; *) iarch=amd64 ;; esac
  iurl="https://cloud-images.ubuntu.com/minimal/releases/noble/release/ubuntu-24.04-minimal-cloudimg-${iarch}.img"
  icache="$HOME/Library/Caches/lima/download/by-url-sha256/$(printf '%s' "$iurl" | shasum -a 256 | cut -d' ' -f1)"
  [ -d "$icache" ] || icache=
  owned=
  for f in brew lima install.log lima-start.log docker.sock docker-api docker-cli; do
    [ -e "$HOME/.kern/$f" ] || [ -L "$HOME/.kern/$f" ] && owned="$owned $f"
  done

  if [ -z "$vmdir$shims$brewed$ca$dlink$zline$dctx$icache$owned" ] && [ ! -d "$HOME/.cache/kern" ]; then
    echo "nothing to remove - kern is not installed on this Mac."
    return 0
  fi
  if [ -n "$yes" ]; then echo "removing:"; else echo "this would be removed:"; fi
  [ -n "$vmdir" ] && item "$(size "$vmdir")" "$vmdir" "the Lima VM '$vm': images, volumes, boxes and config inside it (YOUR DATA)"
  for f in $owned; do
    case $f in
      brew) w="what Homebrew's kern set up" ;;
      lima) w="Lima, downloaded by kern's installer" ;;
      docker-cli) w="Docker's CLI from \`compat docker enable --with-cli\`" ;;
      docker.sock | docker-api) w="kern's Docker API socket on this Mac" ;;
      *) w="a log of kern's on this Mac" ;;
    esac
    item "$(size "$HOME/.kern/$f")" "$HOME/.kern/$f" "$w"
  done
  [ -d "$HOME/.cache/kern" ] && item "$(size "$HOME/.cache/kern")" "$HOME/.cache/kern" "the Mac kern's scratch files"
  [ -n "$icache" ] && item "$(size "$icache")" "$icache" "the Ubuntu image in Lima's download cache"
  for f in $shims; do item "$(size "$f")" "$f" "the kern command"; done
  [ -n "$dlink" ] && item symlink "$HOME/.local/bin/docker" "the link to that Docker CLI"
  [ -n "$zline" ] && item line "$zp" "the DOCKER_HOST lines marked '# kern compat'"
  [ -n "$dctx" ] && item context kern "the docker context 'kern'"
  [ -n "$ca" ] && item cert "$kc" "kern's local CA (\`kern proxy trust\`)"
  [ -n "$brewed" ] && item package getkern/tap/kern "brew uninstall getkern/tap/kern"
  if [ -z "$yes" ]; then
    echo
    echo "nothing was removed. to remove it: $how --yes"
    # A Lima Homebrew installed only as kern's dependency goes with the package: `brew uninstall`
    # removes it (MEASURED on the Mac mini, Homebrew 5). One the user asked for stays.
    if [ -n "$brewed" ] && ! brew list --installed-on-request 2>/dev/null | grep -qx lima; then
      echo "Homebrew installed Lima for kern only, and removes it with the package"
    elif ! echo " $owned " | grep -q ' lima ' && command -v limactl >/dev/null 2>&1; then
      echo "not touched: Homebrew's Lima ($(command -v limactl)): brew uninstall lima, when nothing else needs it"
    fi
    [ -d "$HOME/.kern/mac" ] && echo "not touched: $HOME/.kern/mac, not made by the installer"
    return 0
  fi

  fail=0
  if [ -n "$vmdir" ]; then
    if limactl delete --force "$vm" >/dev/null 2>&1 || ! [ -d "$vmdir" ]; then
      echo "  removed the Lima VM '$vm'"
    else
      echo "kern: could not delete the Lima VM '$vm' (limactl delete --force $vm)" >&2; fail=1
    fi
  fi
  if [ -n "$ca" ]; then
    while security delete-certificate -c "kern local CA" "$kc" >/dev/null 2>&1; do :; done
    echo "  removed kern's local CA from the login keychain"
  fi
  [ -n "$dctx" ] && {
    [ "$(docker context show 2>/dev/null)" = kern ] && docker context use default >/dev/null 2>&1
    docker context rm kern >/dev/null 2>&1 && echo "  removed the docker context 'kern'"
  }
  [ -n "$dlink" ] && rm -f "$HOME/.local/bin/docker"
  if [ -n "$zline" ]; then
    sed -i '' '/# kern compat$/d' "$zp" && echo "  removed the DOCKER_HOST lines from $zp"
    [ -s "$zp" ] || rm -f "$zp"
  fi
  for f in $owned; do rm -rf "${HOME:?}/.kern/$f"; done
  rmdir "$HOME/.kern" 2>/dev/null
  rm -rf "${HOME:?}/.cache/kern"
  if [ -n "$icache" ]; then
    rm -rf "$icache"
    # Lima's cache folders, when that image was all they held.
    rmdir "${icache%/*}" "$HOME/Library/Caches/lima/download" "$HOME/Library/Caches/lima" 2>/dev/null
  fi
  # Lima's home goes too when Lima was kern's and no other VM is in it.
  if echo " $owned " | grep -q ' lima ' && [ -z "${LIMA_HOME:-}" ] && [ -d "$HOME/.lima" ] &&
    [ -z "$(find "$HOME/.lima" -mindepth 1 -maxdepth 1 ! -name '_*' 2>/dev/null)" ]; then
    rm -rf "${HOME:?}/.lima"
  fi
  for f in $shims; do rm -f "$f"; done
  if [ -n "$brewed" ]; then
    brew uninstall getkern/tap/kern >/dev/null 2>&1 && echo "  removed the Homebrew package getkern/tap/kern" ||
      { echo "kern: brew uninstall getkern/tap/kern failed" >&2; fail=1; }
  fi
  echo
  if [ "$fail" = 0 ]; then
    echo "kern is uninstalled."
    [ -d "$HOME/.kern/mac" ] && echo "not touched: $HOME/.kern/mac, not made by the installer"
    hash -r 2>/dev/null
    command -v limactl >/dev/null 2>&1 && echo "not touched: Homebrew's Lima ($(command -v limactl)): brew uninstall lima, when nothing else needs it"
    return 0
  fi
  echo "kern: uninstall INCOMPLETE - the lines above say what is left" >&2
  return 1
}
# <<< kern_mac_uninstall

case "$(uname -s)" in
  Darwin)
    kern_mac_uninstall "curl -fsSL https://getkern.dev/uninstall.sh | sh -s --" "$@"
    exit $?
    ;;
  Linux) ;;
  *) echo "kern: uninstall.sh is for Linux and macOS; on Windows: irm https://getkern.dev/uninstall.ps1 | iex" >&2; exit 1 ;;
esac

# The kern this user runs: PATH first, then where install.sh and the packages put it.
k=$(command -v kern 2>/dev/null || true)
if [ -z "$k" ]; then
  for f in "${KERN_INSTALL_DIR:-$HOME/.local/bin}/kern" /usr/local/bin/kern /usr/bin/kern; do
    if [ -x "$f" ]; then k=$f; break; fi
  done
fi
if [ -z "$k" ]; then
  echo "nothing to remove - no kern on PATH, in ~/.local/bin, /usr/local/bin or /usr/bin."
  exit 0
fi
exec "$k" uninstall "$@"
