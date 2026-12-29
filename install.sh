#!/bin/sh
# The colour codes ARE the printf format, on purpose, everywhere below.
# shellcheck disable=SC2059
# kern installer - downloads the latest prebuilt static binary for this platform.
#
#   curl -fsSL https://getkern.dev/install.sh | sh
#
# Honors:
#   KERN_INSTALL_DIR   where to install (default: ~/.local/bin, or /usr/local/bin as root; on macOS
#                      the `kern` command for the Mac, which Homebrew's formula puts in ~/.kern/brew)
#   KERN_VERSION       a specific release, e.g. v0.63.0 (default: this installer's release)
#   KERN_RELEASE_URL   a mirror holding that release's files (with KERN_VERSION); signatures still checked
#   KERN_VM            macOS only: the Lima VM's name (default: kern)
#   KERN_LIMA_ARGS     macOS only: extra `limactl start` flags for a new VM, e.g. "--vm-type qemu"
# Needs a POSIX shell, curl or wget, tar, and sha256sum, shasum or openssl. kern is a Linux sandbox:
# on macOS this script sets up a small Lima VM and installs kern inside it (kern_macos below). What
# each check does: docs/INSTALL.md, "What the installer checks".
set -eu

REPO="getkern/kern"
# COLOURS ONLY ON A TERMINAL, and never with NO_COLOR set: with the output sent to a file or a pipe
# the codes arrived as literal `[0;32m==>[0m` (seen in a Mac install log, 13/12).
RED=''; GRN=''; DIM=''; ZZ=''; EZZ=''
if [ -z "${NO_COLOR:-}" ]; then
  if [ -t 1 ]; then GRN='\033[0;32m'; DIM='\033[2m'; ZZ='\033[0m'; fi
  if [ -t 2 ]; then RED='\033[0;31m'; EZZ='\033[0m'; fi
fi
err() { printf "${RED}error${EZZ}: %s\n" "$1" >&2; exit 1; }
info() { printf "${GRN}==>${ZZ} %s\n" "$1"; }
note() { printf "${DIM}    %s${ZZ}\n" "$1"; }

# --- written by the release (scripts/stamp-installers.py); empty in the repository ---
# The release's version and the SHA-256 of each of its files. A stamped installer checks its own
# release against these, so a file swapped on the download server is refused even without minisign.
# @@KERN-STAMP-BEGIN@@
script_ver=""
script_sums=""
# @@KERN-STAMP-END@@
# --- what the Mac's install says: one line while it works, one when kern is ready ---
# EVERYTHING ELSE GOES TO ~/.kern/install.log: Lima's boot, brew and the install inside the VM are dozens
# of lines that ask nothing of the reader (measured on the Mac mini). NEVER A SILENT MINUTE though: on
# a terminal the line counts the seconds, and without one an install past two minutes says so.
mac_say() { # LINE
  mline="$1"; mtty=""
  [ -t 1 ] && [ "${TERM:-dumb}" != dumb ] && mtty=1
  if [ -n "$mtty" ]; then printf '%s' "$mline"; else printf '%s\n' "$mline"; fi
  # The counter's `sleep` keeps none of our files open: with one, `install.sh | tee` waited for it.
  (
    n=0
    while sleep 1 >/dev/null 2>&1; do
      kill -0 $$ 2>/dev/null || exit 0
      n=$((n + 1))
      if [ -n "$mtty" ]; then printf '\r%s %s s' "$mline" "$n"
      elif [ "$n" -ge 120 ] && [ $((n % 60)) -eq 0 ]; then printf 'Still working (%s minutes so far)\n' $((n / 60)); fi
    done
  ) &
  tpid=$!
}
mac_quiet() { # the counter ends, and its line stays without the seconds
  [ -n "${tpid:-}" ] || return 0
  kill "$tpid" 2>/dev/null || true
  wait "$tpid" 2>/dev/null || true
  tpid=""
  if [ -n "$mtty" ]; then printf '\r%s\033[K\n' "$mline"; fi
}
mac_end() { rm -rf "${mtmp:?}"; }
# ONE LINE SAYS WHY, ONE WHAT TO DO.
mac_fail() { # WHY WHAT-TO-DO
  mac_quiet
  printf "${RED}error${EZZ}: %s\n%s\n" "$1" "$2" >&2
  mac_end
  exit 1
}
# A step: its words to the log, its status back. In the background and waited for, because a shell takes
# Ctrl-C only between two commands: this way it takes it at once. $rin is what the step reads.
run() {
  "$@" <"${rin:-/dev/null}" >>"$klog" 2>&1 &
  rpid=$!; rrc=0
  wait "$rpid" || rrc=$?
  rpid=""
  return "$rrc"
}
# Free MB where the VM is; a number too large to stop anything when it cannot be read.
mac_free() { df -Pk "${LIMA_HOME:-$HOME}" 2>/dev/null | awk 'NR == 2 { f = int($4 / 1024) } END { print (f == "" ? 999999 : f) }'; }
# A download. A line that carries nothing for a minute is a line that dropped.
mac_get() { run curl -fsSL --connect-timeout 20 --speed-limit 1 --speed-time 60 -o "$1" "$2"; } # FILE URL
# LIMA'S START CAN WAIT FOR EVER: on a line gone silent in the middle of the image, and on a disk that
# filled up under the VM (both measured, 29/12). Both are looked at meanwhile, and end the step: an
# image that has not grown for a minute, a disk with less than 200 MB.
mac_lima() {
  "$@" </dev/null >>"$klog" 2>&1 &
  rpid=$!; rrc=0
  (
    same=0; last=""
    # Its answer is its status, and is given whole: the installer ends it when Lima ends.
    over() { trap '' TERM; kill "$rpid"; exit "$1"; }
    while sleep 5 && kill -0 "$rpid"; do
      [ "$(mac_free)" -ge 200 ] || over 28
      case "$(tail -n 1 "$klog")" in *"ownloading the image"* | *"to download the image"*) ;; *) same=0; continue ;; esac
      size="$(du -sk "$HOME/Library/Caches/lima/download" | cut -f1)"
      if [ "$size" = "$last" ]; then same=$((same + 1)); else same=0; last="$size"; fi
      [ "$same" -lt 12 ] || over 60
    done
  ) >/dev/null 2>&1 &
  wpid=$!
  wait "$rpid" || rrc=$?
  rpid=""
  mac_unwatch
  # A VM whose disk filled up answers nothing any more: it is stopped, and starts again once there is room.
  [ "$cause" != 28 ] || run limactl stop --force "$vm" || true
  return "$rrc"
}
mac_unwatch() {
  [ -n "${wpid:-}" ] || return 0
  kill "$wpid" 2>/dev/null || true
  cause=0
  wait "$wpid" 2>/dev/null || cause=$?
  wpid=""
}
# Lima's agent goes on booting the VM by itself; the next install finds it and goes on from there.
mac_stop() {
  trap '' INT TERM HUP
  [ -z "${rpid:-}" ] || kill "$rpid" 2>/dev/null || true
  mac_unwatch
  mac_quiet
  echo "Stopped. To finish, run the same command again." >&2
  mac_end
  exit 130
}
# WHY A STEP FAILED, from what it wrote in the log: `mark` is where the step began.
mark() { mfrom=$(($(wc -c <"$klog") + 1)); cause=0; }
mac_why() { # WHAT-FAILED
  again="run the same command again"
  say="$(tail -c "+${mfrom:-1}" "$klog" | LC_ALL=C sed 's/.\[[0-9;]*m//g')"
  # A file that is not the one the release published is said in the check's own words.
  bad="$(printf '%s\n' "$say" | sed -n 's/^error: //p' | grep -E 'signature|checksum|is not the file' | tail -n 1)"
  [ -z "$bad" ] || mac_fail "$bad" "Nothing was installed. Details: ~/.kern/install.log"
  # A FULL DISK IS ASKED OF THE DISK: the log could not be written either, so it says nothing of it.
  [ "$(mac_free)" -ge 200 ] || cause=28
  case "cause=${cause} $say" in
    "cause=28 "* | *"o space left on device"* | *"Disk quota exceeded"*)
      mac_fail "the disk is full." "Free about 5 GB, then $again." ;;
    "cause=60 "* | *"ould not resolve"* | *"no such host"* | *"dial tcp"* | *"onnection reset"* | *"onnection refused"* | \
      *"onnection timed out"* | *"Operation timed out"* | *"i/o timeout"* | *"handshake timeout"* | *"unexpected EOF"* | *"ailed to connect"* | *"download failed"* | \
      *"curl: ("* | *"etwork is unreachable"* | *"emporary failure"* | *"proxyconnect"* | *"ailed to fetch"*)
      mac_fail "a download did not finish." "Check the internet connection, then $again." ;;
  esac
  mac_fail "$1" "Run the same command again. Every step is in ~/.kern/install.log"
}

# --- macOS: kern in a small Lima VM ---
# macOS has no namespaces and no cgroups, so there is nothing there for kern to build a box out of;
# it runs in a Linux VM. This sets one up with Lima, without Docker and without containerd inside it,
# installs kern there through the Linux path of this same script, and puts a `kern` command on the
# Mac that starts the VM when it is stopped and runs kern in it, in the current directory. The rest
# of this file is the Linux install and is not reached on a Mac.
#
# Checked against Lima 2.3.0's own source (cmd/limactl): `start` takes --tty, --name, --containerd
# (user, system, user+system, none), --mount-writable and --vm-type; `shell` quotes every argument
# with shellescape before the guest shell sees it, so `kern box ... -- echo "two words"` arrives as
# two words, and --workdir cds into that directory or exits 1. The default template is Ubuntu, whose
# kernel.apparmor_restrict_unprivileged_userns=1 stops rootless boxes: the profile kern carries is
# installed in the VM, the step the Linux path only prints.
# THE MAC'S `kern uninstall`, written into the Mac `kern` below and run from here for Homebrew's
# `kern uninstall` before any VM exists (KERN_UNINSTALL=1). A heredoc in a function, not `$(cat <<...)`:
# macOS's /bin/sh (bash 3.2) misparses a heredoc holding `case` patterns inside a command substitution.
kern_mac_uninstall_src() {
  cat <<'KERN_MAC_UNINSTALL'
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
KERN_MAC_UNINSTALL
}

kern_macos() {
  vm="${KERN_VM:-kern}"
  command -v curl >/dev/null 2>&1 || err "curl is required."
  if ! { mkdir -p "$HOME/.kern" && : >"$HOME/.kern/install.log"; } 2>/dev/null; then
    err "cannot write in $HOME/.kern: the disk is full, or the folder is not yours."
  fi
  klog="$HOME/.kern/install.log"
  mtmp="$(mktemp -d)"
  tpid=""; rpid=""; wpid=""; rin=""; mfrom=1; cause=0
  trap mac_stop INT TERM HUP
  # Lima from Homebrew if it is there, else the latest Lima release, verified, in ~/.kern/lima.
  PATH="$HOME/.kern/lima/bin:$PATH"
  export PATH
  # WHAT IS ABOUT TO HAPPEN, in one line. A VM that is there keeps its images and volumes.
  # One stopped halfway is still being set up: it has no `kern` on the Mac yet.
  mfirst=1
  if [ -d "${LIMA_HOME:-$HOME/.lima}/${vm}" ] && [ -e "${KERN_INSTALL_DIR:-$HOME/.local/bin}/kern" ]; then mfirst=""; mac_say "Updating kern (a few seconds)..."
  elif [ "$(uname -m)" = arm64 ]; then mac_say "Setting up kern (about a minute, only the first time)..."
  else mac_say "Setting up kern (a few minutes, only the first time)..."; fi
  # ROOM FIRST: a VM just made takes about 2 GB, and one the disk filled up under did not start.
  if [ ! -d "${LIMA_HOME:-$HOME/.lima}/${vm}" ]; then
    free="$(mac_free)"
    [ "$free" -ge 3000 ] ||
      mac_fail "kern needs about 3 GB of free disk, and ${free} MB are free." "Free some space, then run the same command again."
  fi
  if ! command -v limactl >/dev/null 2>&1; then
    mark
    if command -v brew >/dev/null 2>&1; then
      run env NONINTERACTIVE=1 brew install lima || mac_why "Homebrew could not install Lima, which kern needs."
    else
      case "$(uname -m)" in
        arm64) larch="arm64" ;;
        x86_64) larch="x86_64" ;;
        *) mac_fail "unsupported Mac architecture: $(uname -m)." "kern runs on Apple silicon and on Intel." ;;
      esac
      mac_get "${mtmp}/latest" https://api.github.com/repos/lima-vm/lima/releases/latest ||
        mac_why "the latest Lima release could not be read."
      ltag="$(sed -n 's/.*"tag_name": *"\(v[^"]*\)".*/\1/p' "${mtmp}/latest" | head -n 1)"
      [ -n "$ltag" ] || mac_why "the latest Lima release could not be read."
      lfile="lima-${ltag#v}-Darwin-${larch}.tar.gz"
      lurl="https://github.com/lima-vm/lima/releases/download/${ltag}"
      { mac_get "${mtmp}/${lfile}" "${lurl}/${lfile}" &&
        mac_get "${mtmp}/SHA256SUMS" "${lurl}/SHA256SUMS"; } || mac_why "Lima could not be downloaded."
      lwant="$(awk -v f="$lfile" '$2 == f { print $1 }' "${mtmp}/SHA256SUMS")"
      lgot="$(shasum -a 256 "${mtmp}/${lfile}" | awk '{ print $1 }')"
      { [ -n "$lwant" ] && [ "$lwant" = "$lgot" ]; } ||
        mac_fail "the Lima download is not the published file (expected ${lwant:-none}, got ${lgot})." "Nothing was installed. Run the same command again."
      mkdir -p "$HOME/.kern/lima"
      run tar -xzf "${mtmp}/${lfile}" -C "$HOME/.kern/lima" || mac_why "Lima could not be unpacked in ~/.kern/lima."
    fi
  fi
  command -v limactl >/dev/null 2>&1 || mac_fail "Lima was installed and is not found." "Open a new terminal, then run the same command again."

  # WHAT THE VM NEEDS BEYOND LIMA'S DEFAULTS, each measured on a Mac mini (macOS 27, Lima 2.3.0):
  # - --mount-inotify: a file changed on the Mac raised no inotify event in the VM, so a dev server's
  #   reload in a box never fired; with it, a box watching a bind mount saw 3 events for 3 writes;
  # - --rosetta: `kern run --platform linux/amd64` had no way to run amd64 binaries; with it, `uname -m`
  #   in an amd64 alpine said x86_64. Apple Silicon only, and only when Rosetta is installed: asking
  #   Lima for it otherwise would put a macOS consent dialog in the middle of a piped install;
  # - --timeout=30m: Lima's first boot installs rsync through apt, and on a slow line that took over
  #   the 10 minutes `limactl start` waits by default, which failed the install with the VM running.
  # Whether the VM exists is read BEFORE `limactl start --help`, which a stand-in limactl (the CI's) may
  # count as a start.
  vexists=""
  if limactl list -q 2>/dev/null | grep -qx "$vm"; then vexists=1; fi
  lhelp="$(limactl start --help 2>/dev/null)"
  vopts=""
  case "$lhelp" in *--mount-inotify*) vopts="--mount-inotify" ;; esac
  if [ "$(uname -m)" = "arm64" ]; then
    case "$lhelp" in
      *--rosetta*)
        if [ -e /Library/Apple/usr/libexec/oah/libRosettaRuntime ]; then
          vopts="$vopts --rosetta"
        fi
        ;;
    esac
  fi
  tout=""
  case "$lhelp" in *--timeout*) tout="--timeout=30m" ;; esac
  # LIMA NEVER ASKS: `limactl shell` of a VM that is stopped wants to know, on a terminal, whether to
  # start it, and waits (seen after a `brew upgrade` with the VM stopped, 28/12). Empty for a Lima
  # without the flag.
  nt=""
  case "$(limactl shell --help 2>/dev/null)" in *--tty*) nt="--tty=false" ;; esac
  vm_on() {
    if [ "$(limactl list --format '{{.Status}}' "$vm" 2>/dev/null)" = "Running" ]; then
      # RUNNING IS NOT READY: after a Ctrl-C the VM goes on booting by itself. Its first boot is waited
      # for, up to five minutes; `lima-boot-done` is what Lima itself waits for.
      n=0
      until run limactl shell ${nt:+"$nt"} "$vm" sudo sh -c '[ -e /run/lima-boot-done ] || [ "$(cut -d. -f1 /proc/uptime)" -gt 300 ]' || [ "$n" -ge 150 ]; do n=$((n + 1)); sleep 2; done
      return 0
    fi
    mark
    # shellcheck disable=SC2086
    mac_lima limactl start --tty=false $tout "$vm" || mac_why "kern's virtual machine did not start."
  }
  # The VM: created once, started when it is stopped.
  if [ -n "$vexists" ]; then
    # STARTED BEFORE IT IS LOOKED INTO: of one that was stopped, Rosetta was taken for missing, and
    # the VM edited again at each install.
    vm_on
    # A VM MADE BY AN EARLIER INSTALL lacks what is listed above: given here, once, with the restart
    # Lima needs to apply it (said first: boxes running in it stop).
    vyaml="${LIMA_HOME:-$HOME/.lima}/${vm}/lima.yaml"
    missing=""
    case " $vopts " in *" --mount-inotify "*) grep -q '^mountInotify: true' "$vyaml" 2>/dev/null || missing="$missing --mount-inotify" ;; esac
    case " $vopts " in *" --rosetta "*) limactl shell ${nt:+"$nt"} "$vm" test -e /proc/sys/fs/binfmt_misc/rosetta 2>/dev/null || missing="$missing --rosetta" ;; esac
    if [ -n "$missing" ]; then
      mac_quiet
      mac_say "Updating kern (about a minute; running containers stop)..."
      # `|| true`: a VM that is already stopped makes `stop` fail, and under `set -e` that ended the
      # install right here (MEASURED on the Mac mini, rc 1 after the line above).
      run limactl stop "$vm" || true
      # shellcheck disable=SC2086
      run limactl edit --tty=false $missing "$vm" || true
    fi
    vm_on
  else
    # THE IMAGE IS UBUNTU 24.04 LTS MINIMAL, not Lima's default. The default is the latest Ubuntu
    # SERVER image, 931 MiB on an Apple Silicon Mac (3.5 min at 4.4 MiB/s, measured), and nobody
    # had chosen it: it came with `template:default`. The minimal LTS image is 200 MiB (arm64) and
    # 232 MiB (amd64), it keeps apt (uidmap) and the AppArmor step, and it does not move every six
    # months. Its SHA256 comes from Ubuntu's own SHA256SUMS over HTTPS, so Lima verifies the image.
    # A Lima without `--set` (older than this script expects) keeps its default image.
    case "$(uname -m)" in
      arm64) iarch="arm64"; garch="aarch64" ;;
      *) iarch="amd64"; garch="x86_64" ;;
    esac
    ibase="https://cloud-images.ubuntu.com/minimal/releases/noble/release"
    ifile="ubuntu-24.04-minimal-cloudimg-${iarch}.img"
    iset=""
    if case "$lhelp" in *--set*) true ;; *) false ;; esac; then
      mark
      mac_get "${mtmp}/image-sums" "${ibase}/SHA256SUMS" || mac_why "Ubuntu's list of files could not be read."
      idigest="$(awk -v f="*${ifile}" '$2 == f { print $1 }' "${mtmp}/image-sums")"
      [ -n "$idigest" ] || mac_why "Ubuntu's list of files does not name ${ifile}."
      iset=".images = [{\"location\": \"${ibase}/${ifile}\", \"arch\": \"${garch}\", \"digest\": \"sha256:${idigest}\"}]"
    fi
    # `template:default` since Lima 2.0, which warns at `template://default` ("should be written");
    # a Lima from before 2.0, as an older Homebrew can have, knows only the old spelling.
    lmaj="$(limactl --version 2>/dev/null | sed -n 's/.*version \([0-9][0-9]*\).*/\1/p')"
    if [ "${lmaj:-0}" -ge 2 ]; then ltpl="template:default"; else ltpl="template://default"; fi
    mark
    # KERN_LIMA_ARGS is split into flags on purpose, e.g. "--vm-type qemu".
    # shellcheck disable=SC2086
    if [ -n "$iset" ]; then
      # shellcheck disable=SC2086
      # THE DOCKER API ON THE MAC: kern's socket in the VM, forwarded by Lima to ~/.kern/docker.sock,
      # where a Mac program (Testcontainers, the docker CLI) finds it once `kern compat docker
      # enable` has turned the socket on. Nothing listens there until then.
      pfset='.portForwards += [{"guestSocket": "/run/user/{{.UID}}/kern/compat-docker.sock", "hostSocket": "{{.Home}}/.kern/docker.sock"}]'
      mac_lima limactl start --tty=false --name="$vm" --containerd=none --mount-writable --set "$iset" --set "$pfset" \
        $vopts $tout ${KERN_LIMA_ARGS:-} "$ltpl" || mac_why "kern's virtual machine was not made."
    else
      # shellcheck disable=SC2086
      mac_lima limactl start --tty=false --name="$vm" --containerd=none --mount-writable \
        $vopts $tout ${KERN_LIMA_ARGS:-} "$ltpl" || mac_why "kern's virtual machine was not made."
    fi
  fi

  # kern inside the VM, through this script's Linux path, as root so it lands in /usr/local/bin:
  # on PATH in every shell, interactive or not, and named by the AppArmor profile kern carries.
  # shellcheck disable=SC2016
  # KERN_INSTALL_FROM_MAC: the AppArmor step below is done here, so the Linux path must not tell
  # the reader to run it by hand (it did, in the middle of a Mac install that then did it itself).
  # THE INSTALLER OF THE RELEASE IT INSTALLS, never main's: a stamped installer runs its own
  # release's (stamped too, so the VM checks its download against the same digests); a pinned
  # KERN_VERSION runs that release's (attached from 0.63.1 on, the tag's file before); the
  # repository's unstamped copy runs the latest release's.
  mver="${KERN_VERSION:-latest}"
  if [ "$mver" = latest ] && [ -n "$script_ver" ]; then mver="v${script_ver}"; fi
  case "$mver" in
    latest)
      url1="https://github.com/${REPO}/releases/latest/download/install.sh"
      url2="https://getkern.dev/install.sh" ;;
    *)
      url1="https://github.com/${REPO}/releases/download/v${mver#v}/install.sh"
      url2="https://raw.githubusercontent.com/${REPO}/v${mver#v}/install.sh" ;;
  esac
  # shellcheck disable=SC2016
  mark
  run limactl shell ${nt:+"$nt"} "$vm" sh -c 'f=$(mktemp) && t="--connect-timeout 20 --speed-limit 1 --speed-time 60" &&
    { curl -fsSL $t "$1" -o "$f" 2>/dev/null || curl -fsSL $t "$2" -o "$f"; } &&
    sudo env KERN_VERSION="$3" KERN_INSTALL_FROM_MAC=1 NO_COLOR=1 sh "$f"; r=$?; rm -f "$f"; exit $r' \
    sh "$url1" "$url2" "$mver" || mac_why "kern could not be installed in its virtual machine."
  mark
  # shellcheck disable=SC2016
  run limactl shell ${nt:+"$nt"} "$vm" sh -c '
    if [ "$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null || echo 0)" = "1" ]; then
      /usr/local/bin/kern doctor --apparmor-profile | sudo tee /etc/apparmor.d/kern >/dev/null &&
        sudo apparmor_parser -r /etc/apparmor.d/kern
    fi' || mac_why "kern's virtual machine could not be finished."
  # WHAT LIMA'S UBUNTU IMAGE LACKS AND A BOX NEEDS, all measured on the Mac:
  # - uidmap: the image gives the user an /etc/subuid range but no newuidmap, so every box ran with a
  #   single-uid map and nginx/redis failed at start (`chown ... Invalid argument`);
  # - passt (pasta): without it a compose service has no outbound network at all, which read as a
  #   "rete front" failure and was blamed on kern before `kern doctor` named the missing pasta;
  # - zstd: images with zstd-compressed layers cannot be pulled without it.
  # The LOCK TIMEOUT: a VM still in its first boot holds apt's lock (Lima installs its own packages
  # then), and the install run again right after a Ctrl-C failed here at once (measured, 13/12).
  # THE LISTS AGAIN WHEN A PACKAGE IS NOT FOUND: a line that dropped in the first boot left apt with none,
  # and every install after that failed at the same place (measured, 29/12).
  # shellcheck disable=SC2016
  run limactl shell ${nt:+"$nt"} "$vm" sh -c '
    { command -v newuidmap && command -v pasta && command -v zstd; } >/dev/null 2>&1 ||
      ! command -v apt-get >/dev/null 2>&1 ||
      sudo apt-get -o DPkg::Lock::Timeout=300 install -y -q uidmap passt zstd ||
      { sudo apt-get -o DPkg::Lock::Timeout=300 update -q &&
        sudo apt-get -o DPkg::Lock::Timeout=300 install -y -q uidmap passt zstd; }' ||
    mac_why "kern's virtual machine could not be finished."
  # THE LAUNCHER: a user service in the VM that runs the Mac's commands inside the user manager's
  # tree. Over ssh a command lands in a login session's scope, outside it, and `kern exec` then asks
  # the user manager for a scope of its own first. MEASURED on the Mac mini: `kern exec` from the
  # Mac 61.5 ms without it, 46.0 with it (median of 20, 0.25 s apart). `linger` keeps the user
  # manager, and so the launcher, alive between ssh sessions. Without it kern still runs, slower.
  # `reset-failed` FIRST: a unit that failed a few starts in a row (a kern without `__launcher`, from
  # an older release) is held by systemd's start limit, and a plain `restart` is refused even once the
  # right binary is there. MEASURED in the VM: `failed` after the restart, `active` with the reset.
  # shellcheck disable=SC2016
  run limactl shell ${nt:+"$nt"} "$vm" sh -c '
    d="$HOME/.config/systemd/user" && mkdir -p "$d" &&
      printf "%s\n" "[Unit]" "Description=kern: the commands from the Mac, run inside the user systemd tree" \
        "" "[Service]" "ExecStart=/usr/local/bin/kern __launcher" "KillMode=process" "Restart=on-failure" \
        "" "[Install]" "WantedBy=default.target" > "$d/kern-launcher.service" &&
      sudo loginctl enable-linger "$(id -un)" &&
      systemctl --user daemon-reload &&
      systemctl --user enable kern-launcher.service >/dev/null 2>&1 &&
      { systemctl --user reset-failed kern-launcher.service 2>/dev/null; true; } &&
      systemctl --user restart kern-launcher.service' ||
    echo "the launcher did not start: kern runs, and kern exec from the Mac takes about 15 ms more" >>"$klog"

  # A CHANGE ON THE MAC, TOLD WITHOUT CHANGING THE FILE. Lima's agent makes the event a watcher in a box
  # waits for by writing the file's date again, and one set meanwhile was lost: MEASURED, 33 of 2512.
  # `kern __lima-notices` runs that agent and makes the same event with nothing changed. By a systemd
  # GENERATOR, because Lima writes its unit again at each start: whatever command it has then is the one
  # run. Where the unit is not one known here, or kern cannot, nothing is put before it.
  cat >"${mtmp}/notices" <<'NOTICES'
#!/bin/sh
# Written by kern (install.sh): Lima's agent run by `kern __lima-notices`, which tells the watchers of
# changed files without writing the files. Remove this file and restart the VM to go back.
k=/usr/local/bin/kern
c=$(sed -n 's,^ExecStart=\(/[^ ]*/lima-guestagent .*\)$,\1,p' /etc/systemd/system/lima-guestagent.service 2>/dev/null)
[ -n "$c" ] && [ "$(printf '%s\n' "$c" | wc -l)" -eq 1 ] || exit 0
"$k" __lima-notices /bin/true >/dev/null 2>&1 || exit 0
mkdir -p "$1/lima-guestagent.service.d" &&
  printf '[Service]\nExecStart=\nExecStart=%s __lima-notices %s\n' "$k" "$c" > "$1/lima-guestagent.service.d/kern.conf"
NOTICES
  # shellcheck disable=SC2016
  rin="${mtmp}/notices"
  run limactl shell ${nt:+"$nt"} "$vm" sudo sh -c '
    g=/etc/systemd/system-generators/kern-lima-notices
    mkdir -p "${g%/*}" && cat > "$g.new" && chmod 755 "$g.new" && mv "$g.new" "$g" &&
      systemctl daemon-reload || exit 1
    systemctl cat lima-guestagent.service 2>/dev/null | grep -q "kern __lima-notices" || exit 0
    systemctl restart lima-guestagent.service' ||
    echo "Lima's notices of changed files are left as they are: a date set right after a file is written may be lost" >>"$klog"
  rin=""

  # The `kern` command on the Mac: in KERN_INSTALL_DIR when one is given (Homebrew's `kern` runs it
  # from ~/.kern/brew and is itself what PATH finds), else in ~/.local/bin.
  shimdir="${KERN_INSTALL_DIR:-$HOME/.local/bin}"
  mkdir -p "$shimdir"
  # WRITTEN BESIDE, THEN GIVEN ITS NAME: a `kern` that is running is a shell still reading this file, and written over
  # it went on from the middle of the new one (MEASURED: a `compose up` ran a second time when it ended).
  for f in "$shimdir"/.kern-new.*; do
    if [ -f "$f" ] && ! kill -0 "${f##*.}" 2>/dev/null; then rm -f "$f"; fi
  done
  # The shim's own `$` must reach the file unexpanded: single quotes on purpose.
  # shellcheck disable=SC2016
  {
    printf '%s\n' '#!/bin/sh'
    printf '%s\n' "# kern on macOS: runs kern inside the Lima VM '${vm}' (set up by kern's install.sh), starting"
    printf '%s\n' "# the VM when it is stopped. Under your home the current directory is the same path in the VM,"
    printf '%s\n' "# mounted writable; elsewhere kern runs in the VM's home."
    printf '%s\n' "# Remove: kern uninstall (it shows what it removes; --yes removes it)"
    printf '%s\n' 'PATH="$HOME/.kern/lima/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"'
    printf "vm='%s'\n" "$vm"
    printf "nt='%s'\n" "$nt"
    kern_mac_uninstall_src
    # `kern uninstall` is the Mac's own, before the VM is started: it deletes the VM.
    printf '%s\n' '[ "${1:-}" = uninstall ] && { shift; kern_mac_uninstall "kern uninstall" "$@"; exit $?; }'
    printf "shimdir='%s'\n" "$shimdir"
    sed 1d <<'SELFUP'
# `kern self-update` ON A MAC is the Mac's: the VM's kern sits in /usr/local/bin as root, and its own
# self-update said "run it as root" (measured on 0.63.2), while the Mac `kern` itself must change with
# it. So: the release's install.sh again, which updates both and keeps the VM (Homebrew: brew upgrade,
# then the first command sets the VM up, run here). `--check` is the VM kern's own, which writes
# nothing. EXEC, never a call: install.sh rewrites this very file, and a shell still reading it would
# read the new file from the old offset.
if [ "${1:-}" = self-update ] && [ "${2:-}" != --check ]; then
  shift
  to=
  while [ $# -gt 0 ]; do
    case $1 in
      --to) to=${2:-}; shift 2 || shift ;;
      --to=*) to=${1#--to=}; shift ;;
      --rollback) echo "kern: self-update --rollback: on a Mac, install the release you want back: kern self-update --to X.Y.Z" >&2; exit 2 ;;
      *) echo "kern: self-update: unknown argument \"$1\" - it takes --check or --to X.Y.Z" >&2; exit 2 ;;
    esac
  done
  if [ "$shimdir" = "$HOME/.kern/brew" ]; then
    [ -z "$to" ] || { echo "kern: Homebrew installs the tap's release: brew update && brew upgrade getkern/tap/kern" >&2; exit 2; }
    PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"
    # The tap's new formula is read at `brew update`, which `upgrade` alone skips when one ran a few minutes ago.
    brew update || true
    brew upgrade getkern/tap/kern || exit $?
    exec "$(brew --prefix)/bin/kern" version
  fi
  if [ -n "$to" ]; then
    u="https://github.com/getkern/kern/releases/download/v${to#v}/install.sh"
  else
    u="https://getkern.dev/install.sh"
  fi
  [ "$shimdir" = "$HOME/.local/bin" ] || export KERN_INSTALL_DIR="$shimdir"
  export KERN_VM="$vm"
  [ -z "$to" ] || export KERN_VERSION="v${to#v}"
  exec sh -c 'f=$(mktemp) && curl -fsSL "$1" -o "$f" || { echo "kern: self-update: could not download $1" >&2; rm -f "$f"; exit 1; }; sh "$f"; r=$?; rm -f "$f"; exit $r' sh "$u"
fi
SELFUP
    sed 1d <<'SHIM'
PATH="$HOME/.kern/lima/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"
d="${LIMA_HOME:-$HOME/.lima}/$vm"
# Running = Lima's host agent is alive. Reading its pid file costs nothing; `limactl list` cost 30 ms.
p=$(cat "$d/ha.pid" 2>/dev/null)
if [ -z "$p" ] || ! kill -0 "$p" 2>/dev/null; then
  # A VM made before kern forwarded its Docker API socket gets the forward here, at a start: Lima
  # edits only a stopped VM. Only once `kern compat docker enable` asked for it (`docker-api`).
  if [ -e "$HOME/.kern/docker-api" ] && ! grep -q 'kern/compat-docker.sock' "$d/lima.yaml" 2>/dev/null; then
    limactl edit "$vm" --tty=false --start=false \
      --set '.portForwards += [{"guestSocket": "/run/user/{{.UID}}/kern/compat-docker.sock", "hostSocket": "{{.Home}}/.kern/docker.sock"}]' >/dev/null 2>&1
  fi
  # SAID, ON A TERMINAL ONLY: a VM stopped by a Mac restart took its boot with nothing printed, and
  # read as a hang. A program reading kern's stderr (the SDKs) gets nothing new.
  [ -t 2 ] && echo "Starting kern (a few seconds)..." >&2
  mkdir -p "$HOME/.kern"
  limactl start --tty=false "$vm" >"$HOME/.kern/lima-start.log" 2>&1 ||
    { if grep -q 'o space left on device' "$HOME/.kern/lima-start.log" 2>/dev/null; then
        printf '%s\n' "kern: the disk is full." "Free about 5 GB, then run the same command again." >&2
      else printf '%s\n' "kern: its virtual machine did not start." "To try again, run the same command. Details: ~/.kern/lima-start.log" >&2; fi
      exit 125; }
fi
q() { R=; s=$1; while :; do case $s in *"'"*) R="$R${s%%"'"*}'\\''"; s=${s#*"'"} ;; *) R="'$R$s'"; break ;; esac; done; }
# What the VM shares with this Mac: the home, mounted at the same path. kern refuses a bind source
# outside it instead of giving the box an empty directory of the VM's there.
KERN_HOST_SHARED=$HOME
names=KERN_HOST_SHARED
case "$PWD" in
  "$HOME" | "$HOME"/*) w=$PWD ;;
  *) w=; KERN_HOST_CWD=$PWD; names="$names KERN_HOST_CWD" ;;
esac
# THE MAC'S ENVIRONMENT, so `-e TOKEN` and `${VAR}` in a compose file read what they read on Linux,
# minus what describes this Mac rather than the work (its paths, shell, terminal, locale, session,
# loader). The VALUES go through a 0600 file under the home, which the VM shares and the command in the
# VM reads and deletes before it starts kern: never a command line, because macOS `ps` lists every
# user's arguments. (ssh's SendEnv was tried first and measured unreliable here: over Lima's shared
# connection, the process that opened it decides which names pass, for every later session.)
for n in $(env | sed -n 's/^\([A-Za-z_][A-Za-z0-9_]*\)=.*/\1/p'); do
  case $n in
    PATH | HOME | SHELL | USER | LOGNAME | PWD | OLDPWD | SHLVL | TMPDIR | TERM | TERM_* | COLORTERM | \
      LANG | LC_* | SSH_* | XPC_* | __CF* | XDG_* | KERN_BIN | KERN_HOST_* | LIMA_* | HOMEBREW_* | \
      LD_* | DYLD_* | INFOPATH | MANPATH | COMMAND_MODE | SECURITYSESSIONID | LaunchInstanceID | \
      MallocNanoZone | OSLogRateLimit | ZDOTDIR | PS1 | PS2 | _ ) continue ;;
  esac
  names="$names $n"
done
ed="$HOME/.cache/kern"
[ -d "$ed" ] || mkdir -p "$ed"
# A FILE WHOSE COMMAND NEVER RAN goes at the next call: the VM deletes each one as it reads it, and
# one is left only when ssh failed before the command started. Its name carries the pid of the shim
# that wrote it; one whose process is gone is stale. Builtins only, so a call with nothing stale
# starts no process for this.
for sf in "$ed"/shim-env.* "$ed"/ports.*; do
  [ -e "$sf" ] || continue
  kill -0 "${sf##*.}" 2>/dev/null || rm -f "$sf"
done
ef="$ed/shim-env.$$"
umask 077
: > "$ef" || { echo "kern: cannot write $ef" >&2; exit 125; }
for n in $names; do
  eval "[ -n \"\${$n+set}\" ]" || continue
  eval "v=\${$n}"
  q "$v"
  printf 'export %s=%s\n' "$n" "$R" >> "$ef"
done
q "$ef"
# THE VM MAY BE REFUSED THE FIRST READ: over Lima's virtiofs a file this Mac has just made answers
# "Permission denied" now and then, and is readable 50 ms later (MEASURED: 15 reads in 600 needed one
# retry, none a second). Read it again, ten times at most, and never start kern without it: a box
# run without the Mac's environment is wrong silently. `command .` so a failed read does not end a
# POSIX shell.
# THE DELETE IS QUIET for the same reason: refused now and then like the read, it printed `rm: cannot
# remove ...: Permission denied` into the user's command (measured, 1 in 20 parallel calls), and the
# file it left is removed by the sweep at the top of the next call, whose writer is gone by then.
# THE FILE IS READ AND DELETED FIRST, before the `cd`: a directory the VM cannot enter used to end
# the command there and leave the Mac's environment on disk.
c="f=$R; n=0; until command . \"\$f\" 2>/dev/null; do n=\$((n+1)); [ \$n -lt 10 ] || { rm -f \"\$f\"; echo \"kern: the VM could not read \$f\" >&2; exit 125; }; sleep 0.05; done; rm -f \"\$f\" 2>/dev/null;"
if [ -n "$w" ]; then q "$w"; c="$c cd $R || exit 125;"; fi
c="$c exec /usr/local/bin/kern"
# `self-update --check` reaches here alone (the update itself is the Mac's, above). The VM's kern is
# root's, in /usr/local/bin, and its check refused a user who cannot replace it (measured on 0.63.2):
# asked through sudo, which Lima's user has without a password. It writes nothing.
[ "${1:-}" = self-update ] && c="${c% exec /usr/local/bin/kern} exec sudo -n /usr/local/bin/kern"
# `--with-cli` on a Mac is the Mac's docker CLI, installed here; the VM is asked only to enable.
mac_cli=
case "$1 $2 $3 $4" in
  "compat docker enable --with-cli") mac_cli=1; set -- compat docker enable ;;
esac
for a in "$@"; do q "$a"; c="$c $R"; done
# Fast path: ssh over the connection Lima keeps open (12 ms, against 40 ms for `limactl shell`).
# ssh joins its arguments into one line for the remote shell, so each one is single-quoted above.
fast=
if [ -r "$d/ssh.config" ] && grep -qx "Host lima-$vm" "$d/ssh.config" 2>/dev/null; then fast=1; fi
vm_run() {
  if [ -n "$fast" ]; then ssh -F "$d/ssh.config" -q -T "lima-$vm" "$1"; else limactl shell ${nt:+"$nt"} "$vm" sh -c "$1"; fi
}
# HTTPS FOR THE .localhost NAMES: the VM makes the authority and serves the names, and the browsers
# that must trust it are the Mac's, which read the login keychain. So `kern proxy trust` adds it there
# after the VM has made it, and `untrust` takes it out; macOS asks for the password in a window.
case "$1 $2 $3" in
  "compat docker enable" | "compat docker disable")
    vm_run "$c" || exit $?
    ks="$HOME/.kern/docker.sock"
    zp="$HOME/.zprofile"
    if [ "$3" = disable ]; then
      [ -n "$fast" ] && ssh -F "$d/ssh.config" -O cancel -L "$ks:/run/user/$(id -u)/kern/compat-docker.sock" "lima-$vm" >/dev/null 2>&1
      rm -f "$ks" "$HOME/.kern/docker-api"
      if [ -x "$HOME/.kern/docker-cli/docker" ]; then
        [ "$(readlink "$HOME/.local/bin/docker" 2>/dev/null)" = "$HOME/.kern/docker-cli/docker" ] && rm -f "$HOME/.local/bin/docker"
        rm -rf "$HOME/.kern/docker-cli" && echo "  Docker's CLI that --with-cli installed is removed"
      fi
      if [ -f "$zp" ] && grep -q '# kern compat$' "$zp"; then
        sed -i '' '/# kern compat$/d' "$zp" && echo "  DOCKER_HOST is out of $zp (a shell that set it keeps it until it closes)"
        [ -s "$zp" ] || rm -f "$zp"
      fi
      command -v docker >/dev/null 2>&1 && docker context inspect kern >/dev/null 2>&1 && {
        [ "$(docker context show 2>/dev/null)" = kern ] && docker context use default >/dev/null 2>&1
        docker context rm kern >/dev/null 2>&1 && echo "  the kern docker context on this Mac is removed"
      }
      exit 0
    fi
    mkdir -p "$HOME/.kern" && : > "$HOME/.kern/docker-api"
    # At once, on the connection Lima keeps open: the VM's socket at ~/.kern/docker.sock. The VM's
    # own forward (made at creation, or at its next start) keeps it there across restarts, but only
    # from a start on: whenever the socket is not there now, this makes it. MEASURED before: on a VM
    # created with the forward, `disable` removed the socket and the next `enable` made none, since
    # it asked only whether lima.yaml had the forward.
    if [ -n "$fast" ] && [ ! -S "$ks" ]; then
      # A forward of the same path from an earlier `enable` is cancelled first: ssh refuses one it
      # already has, and the socket file it served may be gone.
      ssh -F "$d/ssh.config" -O cancel -L "$ks:/run/user/$(id -u)/kern/compat-docker.sock" "lima-$vm" >/dev/null 2>&1
      rm -f "$ks"
      ssh -F "$d/ssh.config" -O forward -L "$ks:/run/user/$(id -u)/kern/compat-docker.sock" "lima-$vm" >/dev/null 2>&1
    fi
    echo "  on this Mac the Docker API is $ks"
    if [ -n "$mac_cli" ]; then
      # Docker's static CLI for macOS, its SHA-256 written here so the release's signature covers it
      # (measured 2026-11-28: 29.10.1, about 10 MB). Only docker/docker is kept.
      case "$(uname -m)" in
        arm64) carch=aarch64; csum=c4fc3a3afe720b76a23d499a8f43d5b9774a09f7b85f1af75d9005b32a7b2cf4 ;;
        *) carch=x86_64; csum=3dc940c19679e254a9d03930af5fa03aeff14b35200b0d5945e1b018eba60e7f ;;
      esac
      cdir="$HOME/.kern/docker-cli"; mkdir -p "$cdir"; tgz="$cdir/.docker.tgz"
      echo "  downloading Docker's CLI 29.10.1 for macOS ($carch, about 10 MB)"
      if curl -fsSL --proto '=https' -o "$tgz" "https://download.docker.com/mac/static/stable/$carch/docker-29.10.1.tgz" &&
        [ "$(shasum -a 256 "$tgz" | cut -d' ' -f1)" = "$csum" ] &&
        tar -xzf "$tgz" -C "$cdir" --strip-components=1 docker/docker; then
        rm -f "$tgz"
        if ! command -v docker >/dev/null 2>&1; then
          mkdir -p "$HOME/.local/bin" && ln -sf "$cdir/docker" "$HOME/.local/bin/docker"
          echo "  Docker's CLI 29.10.1 is $cdir/docker (linked at ~/.local/bin/docker)"
        else
          echo "  Docker's CLI 29.10.1 is $cdir/docker (another docker comes first in PATH, so no link was made)"
        fi
      else
        rm -f "$tgz"
        echo "kern: Docker's CLI could not be downloaded or is not the archive kern knows; nothing installed" >&2
      fi
    fi
    if [ -S /var/run/docker.sock ] || [ -S "$HOME/.docker/run/docker.sock" ]; then
      if command -v docker >/dev/null 2>&1; then
        docker context inspect kern >/dev/null 2>&1 ||
          docker context create kern --description "kern's Docker API" --docker "host=unix://$ks" >/dev/null 2>&1
        echo "  Docker stays the default: \`docker context use kern\` points the docker CLI and VS Code at kern; docker-py and Testcontainers: DOCKER_HOST=unix://$ks"
      else
        echo "  Docker stays the default; programs reach kern with DOCKER_HOST=unix://$ks"
      fi
    else
      grep -q '# kern compat$' "$zp" 2>/dev/null || {
        printf '%s\n' "export DOCKER_HOST=unix://$ks  # kern compat" "export TESTCONTAINERS_RYUK_DISABLED=true  # kern compat" >> "$zp"
      }
      echo "  programs that read DOCKER_HOST reach kern from your next login ($zp has it); in this shell:"
      echo "  export DOCKER_HOST=unix://$ks TESTCONTAINERS_RYUK_DISABLED=true"
    fi
    exit 0
    ;;
esac
case "$1 $2" in
  "proxy trust" | "proxy untrust")
    kc="$HOME/Library/Keychains/login.keychain-db"
    ca_name=$(vm_run '/usr/local/bin/kern __local-ca' 2>/dev/null | sed -n 1p)
    vm_run "$c" || exit $?
    if [ "$2" = untrust ]; then
      [ -n "$ca_name" ] && while security delete-certificate -c "$ca_name" "$kc" >/dev/null 2>&1; do :; done
      echo "kern: the local CA is out of your login keychain too"
      exit 0
    fi
    pem="$ed/kern-local-ca.pem"
    ca=$(vm_run '/usr/local/bin/kern __local-ca' 2>/dev/null)
    ca_name=$(printf '%s\n' "$ca" | sed -n 1p)
    printf '%s\n' "$ca" | sed 1d > "$pem"
    [ -s "$pem" ] || { echo "kern: the VM gave no local CA back" >&2; exit 1; }
    [ -n "$ca_name" ] && while security delete-certificate -c "$ca_name" "$kc" >/dev/null 2>&1; do :; done
    if security add-trusted-cert -r trustRoot -p ssl -k "$kc" "$pem"; then
      rm -f "$pem"
      echo "kern: trusted in your login keychain: Safari and Chrome on this Mac, and Firefox where it reads the system's roots (its default)"
      exit 0
    fi
    rm -f "$pem"
    # Refused trust still leaves the certificate imported: taken out, so nothing is left half done.
    [ -n "$ca_name" ] && while security delete-certificate -c "$ca_name" "$kc" >/dev/null 2>&1; do :; done
    echo "kern: your login keychain did not take the local CA (macOS asks for your password in a window: run \`kern proxy trust\` in Terminal, not over ssh)" >&2
    exit 1
    ;;
esac
# NO STDIN FOR A COMMAND THAT DOES NOT READ IT. ssh forwards whatever is on stdin to the VM, so a
# command that never reads it still took it: lines pasted after `kern sandbox run ...` vanished into
# it, and `printf x | (kern run --rm alpine true; cat)` left nothing for `cat` (measured on the Mac
# mini; on Linux, and under Docker, the line stays for the next command). For the verbs below, unless
# something asks for input (`-i` alone or in a cluster such as `-it`/`-dit`, `--interactive`,
# `-a`/`--attach`, `--password-stdin`, a lone `-` for code or a file on stdin), stdin is /dev/null.
# Every other verb (`top`, `attach`, `compose`, `load`, `login`, `build`...) keeps it as before.
no_in=
case "$1" in
  run | create | exec | box | start | restart | stop | kill | rm | ps | logs | inspect | pull | images | \
    image | volume | network | stats | port | rename | wait | doctor | version | --version | sandbox | gc) no_in=1 ;;
esac
# COMPOSE BY ITS SUBCOMMAND, past its own options: `up`, `down`, `ps`, `logs`... read nothing (Docker's
# do not either), `exec` and `run` take the terminal's input and keep it.
if [ "$1" = compose ]; then
  skip= sub=
  for a in "$@"; do
    [ "$a" = compose ] && [ -z "$sub" ] && [ -z "$skip" ] && continue
    if [ -n "$skip" ]; then skip=; continue; fi
    case $a in
      -f | --file | -p | --project-name | --project-directory | --env-file | --profile) skip=1 ;;
      -*) ;;
      *) sub=$a; break ;;
    esac
  done
  case $sub in
    up | down | ps | logs | config | pull | build | stop | start | restart | rm | kill | top | images | \
      port | version | ls | wait | events | create | pause | unpause) no_in=1 ;;
  esac
fi
if [ -n "$no_in" ]; then
  for a in "$@"; do
    case $a in
      - | --interactive | --interactive=* | --attach | --attach=* | -a | --password-stdin) no_in= ;;
      --*) ;;
      -*i*) no_in= ;;
    esac
  done
fi
run_c() {
  if [ -n "$fast" ]; then
    if [ -n "$no_in" ]; then
      # Still a terminal for the output when there is one (colors, tables), with nothing typed into it.
      if [ -t 1 ]; then ssh -F "$d/ssh.config" -q -tt "lima-$vm" "$c" </dev/null; return; fi
      ssh -F "$d/ssh.config" -q -T -n "lima-$vm" "$c"; return
    fi
    t=-T; [ -t 0 ] && [ -t 1 ] && t=-t
    ssh -F "$d/ssh.config" -q "$t" "lima-$vm" "$c"; return
  fi
  if [ -n "$no_in" ]; then limactl shell ${nt:+"$nt"} "$vm" sh -c "$c" </dev/null; return; fi
  limactl shell ${nt:+"$nt"} "$vm" sh -c "$c"
}
# A PUBLISHED PORT THIS MAC ALREADY USES IS SAID. Lima carries a box's port to the Mac's localhost,
# and when another program there holds it, Lima only writes "address already in use" in its own log:
# localhost answered with that other program (MEASURED: an MLX server on 127.0.0.1:8080, a kern stack
# publishing 8080, `curl localhost:8080` gave the MLX server's "Not Found"). Docker refuses the port.
# Checked for the verbs that start boxes: two seconds in while the command still runs (an attached
# `run` or `up`), or when it returns sooner. A listener that is not Lima's own host agent is the clash.
# `run` and `create` only when they publish: the check is two calls to the VM and an `lsof`, and
# MEASURED on the Mac mini it added 30 ms (23-38) to every `kern run`, ports or not.
pchk=
case "$1" in start | restart) pchk=1 ;; esac
case "$1" in
  run | create)
    for a in "$@"; do
      case $a in -p | -p?* | --publish | --publish=* | -P | --publish-all) pchk=1; break ;; esac
    done
    ;;
esac
if [ "$1" = compose ]; then case $sub in up | start | restart | create) pchk=1 ;; esac; fi
ports_now() {
  vm_run "/usr/local/bin/kern ps --format '{{.Ports}}'" 2>/dev/null </dev/null |
    tr ',' '\n' | sed -n 's/.*:\([0-9][0-9]*\)->.*/\1/p' | sort -u
}
# WHICH PORTS. For `run`/`create`, the host ports the command line names (`-p 8080:80`,
# `-p 127.0.0.1:8080:80`, `--publish=8080:80/udp`): no call to the VM at all. For the others, the ports
# the VM shows after the command that it did not show before it, so a clash already said for an
# earlier command is not said again. MEASURED on the Mac mini: asking the VM before and after added
# 22 ms to `run -p`, and 30 ms to every `run` when it was asked for all of them.
arg_ports() {
  want=
  for a in "$@"; do
    if [ -n "$want" ]; then v=$a; want=; else
      case $a in
        -p | --publish) want=1; continue ;;
        -p?*) v=${a#-p} ;;
        --publish=*) v=${a#--publish=} ;;
        *) continue ;;
      esac
    fi
    v=${v%%/*}
    case $v in
      *:*:*) h=${v#*:}; h=${h%%:*} ;;
      *:*) h=${v%%:*} ;;
      *) continue ;;
    esac
    case $h in '' | *[!0-9]*) ;; *) echo "$h" ;; esac
  done
}
wait_before() { before=$(cat "$bf" 2>/dev/null); }
ports_new() {
  for pt in $(ports_now); do
    case " $before " in *" $pt "*) ;; *) echo "$pt" ;; esac
  done
}
said=
port_check() {
  for pt in $("$@"); do
    case " $said " in *" $pt "*) continue ;; esac
    who=$(lsof -nP -iTCP:"$pt" -sTCP:LISTEN -Fc 2>/dev/null | sed -n 's/^c//p' | grep -vx limactl | head -1)
    [ -n "$who" ] || continue
    said="$said $pt"
    warn_port "$pt" "$who"
  done
}
if [ -z "$pchk" ]; then
  if [ -n "$fast" ]; then
    if [ -n "$no_in" ]; then
      if [ -t 1 ]; then exec ssh -F "$d/ssh.config" -q -tt "lima-$vm" "$c" </dev/null; fi
      exec ssh -F "$d/ssh.config" -q -T -n "lima-$vm" "$c"
    fi
    t=-T; [ -t 0 ] && [ -t 1 ] && t=-t
    exec ssh -F "$d/ssh.config" -q "$t" "lima-$vm" "$c"
  fi
  if [ -n "$no_in" ]; then exec limactl shell ${nt:+"$nt"} "$vm" sh -c "$c" </dev/null; fi
  exec limactl shell ${nt:+"$nt"} "$vm" sh -c "$c"
fi
warn_port() {
  echo "kern: warning: port $1 on this Mac is held by $2, so localhost:$1 reaches $2 and not the box; stop it or publish another port" >&2
}
if [ "$1" = run ] || [ "$1" = create ]; then
  # ASKED BEFORE THE BOX EXISTS, IN PARALLEL WITH ITS START: a program that holds the port on this Mac
  # (an MLX server, a dev server) held it before the command began, so a connection to it answers
  # now. `nc -z` costs one short process when the port is free, which is nearly always; `lsof` runs
  # only on a port that answered, to name what holds it, and Lima's own forward (an earlier box) is
  # not a clash. MEASURED on the Mac mini, against `run -p` without any check: an `lsof` after the
  # command added 9.6 ms, two calls to the VM 22 ms.
  check_args() {
    for pt in $(arg_ports "$@"); do
      nc -z -G 1 127.0.0.1 "$pt" >/dev/null 2>&1 || continue
      who=
      for l in $(lsof -nP -iTCP:"$pt" -sTCP:LISTEN -Fc 2>/dev/null); do
        case $l in climactl) ;; c?*) who=${l#c}; break ;; esac
      done
      [ -n "$who" ] && warn_port "$pt" "$who"
    done
  }
  check_args "$@" &
  bg=$!
  run_c
  rc=$?
  wait "$bg" 2>/dev/null
  exit $rc
fi
# WHAT WAS THERE BEFORE, asked in parallel with the command: a service takes far longer to publish
# its ports than the VM takes to answer, and asked first it added its round trip to every `compose up`.
bf="$ed/ports.$$"
( ports_now | tr '\n' ' ' > "$bf" ) &
pb=$!
( sleep 2 </dev/null >/dev/null 2>&1 && wait_before && port_check ports_new ) &
bg=$!
run_c
rc=$?
wait "$pb" 2>/dev/null
before=$(cat "$bf" 2>/dev/null)
if kill "$bg" 2>/dev/null; then
  wait "$bg" 2>/dev/null
  [ "$rc" -eq 0 ] && port_check ports_new
fi
rm -f "$bf"
exit $rc
SHIM
  } > "${shimdir}/.kern-new.$$" && chmod 755 "${shimdir}/.kern-new.$$" && sh -n "${shimdir}/.kern-new.$$" && mv -f "${shimdir}/.kern-new.$$" "${shimdir}/kern" ||
    { rm -f "${shimdir}/.kern-new.$$"; mac_why "the kern command could not be written in ${shimdir}."; }
  mark
  kver="$("${shimdir}/kern" --version 2>>"$klog")" || mac_why "kern was installed and does not answer."
  # WHERE THE NEXT COMMAND CAN BE TYPED AS IT IS. Homebrew's `kern` runs this and then the command it was
  # given, so nothing is left to try; a directory the caller chose is the caller's to put on PATH.
  next=" Try: kern run --rm alpine echo hello"
  if [ "$shimdir" = "$HOME/.kern/brew" ]; then next=""
  elif [ -n "${KERN_INSTALL_DIR:-}" ]; then next=" Try: ${shimdir}/kern run --rm alpine echo hello"
  else
    case ":${PATH}:" in
      *":${shimdir}:"*) ;;
      *)
        # shellcheck disable=SC2016
        line='export PATH="$HOME/.local/bin:$PATH"'
        grep -qsxF "$line" "$HOME/.zshrc" || printf '%s\n' "$line" >> "$HOME/.zshrc"
        next=" Open a new terminal, then try: kern run --rm alpine echo hello" ;;
    esac
  fi
  mac_quiet
  trap - INT TERM HUP
  mac_end
  # WHAT ONE SHOULD KNOW BEFORE THE FIRST CONTAINER, said once: the VM has the home folder, writable.
  if [ -n "$mfirst" ]; then echo "Containers can use the files in your home folder."; fi
  echo "${kver} is ready.${next}"
}

# --- platform detection ---
os="$(uname -s)"
# Darwin runs kern_macos above: kern in a Lima VM, and a `kern` command on the Mac.
case "$os" in
  Linux) ;;
  Darwin)
    if [ "${KERN_UNINSTALL:-}" = 1 ]; then
      set +eu
      eval "$(kern_mac_uninstall_src)"
      kern_mac_uninstall "${KERN_UNINSTALL_HOW:-kern uninstall}" "$@"
      exit $?
    fi
    kern_macos
    exit 0
    ;;
  *) err "kern is Linux-only (detected $os)." ;;
esac
case "$(uname -m)" in
  x86_64 | amd64) arch="x86_64-unknown-linux-musl" ;;
  aarch64 | arm64) arch="aarch64-unknown-linux-musl" ;;
  *) err "unsupported architecture: $(uname -m) (x86_64 and aarch64 are published)." ;;
esac

# --- downloader ---
# The IPv4 retry is not paranoia: inside a WSL2 distro whose curl is built against c-ares (Alpine's
# is), an AAAA lookup against the WSL NAT resolver can go unanswered while the A record resolves
# perfectly. curl then reports "Could not resolve host" for a name that `getent hosts` resolves a
# second later, which reads as a broken installer rather than a broken lookup. Measured on Windows 10
# 22H2: the same URL fails plain and returns 200 with --ipv4. One retry, and it says why.
if command -v curl >/dev/null 2>&1; then
  dl() {
    # A line that carries nothing for a minute is one that dropped: said, not waited for.
    curl -fsSL --connect-timeout 20 --speed-limit 1 --speed-time 60 "$1" -o "$2" && return 0
    echo "  download failed, retrying over IPv4 only (some WSL/musl resolvers stall on AAAA)" >&2
    curl -fsSL --ipv4 --connect-timeout 20 --speed-limit 1 --speed-time 60 "$1" -o "$2"
  }
elif command -v wget >/dev/null 2>&1; then
  dl() {
    wget -qO "$2" "$1" && return 0
    echo "  download failed, retrying over IPv4 only (some WSL/musl resolvers stall on AAAA)" >&2
    wget -qO "$2" -4 "$1"
  }
else
  err "need curl or wget to download."
fi
# awk and tar, said up front: a minimal openSUSE (its container image, measured 14/12) has neither
# awk nor gawk, and the install stopped at "awk: command not found", exit 127, with nothing else.
command -v awk >/dev/null 2>&1 ||
  err "need awk, to read the release's checksums: install it with your package manager (openSUSE: zypper install gawk), then run this line again."
command -v tar >/dev/null 2>&1 ||
  err "need tar, to unpack kern: install it with your package manager, then run this line again."

# A stamped installer installs its own release: "latest" is the release that published it.
ver="${KERN_VERSION:-latest}"
if [ "$ver" = latest ] && [ -n "$script_ver" ]; then
  ver="v${script_ver}"
fi
asset="kern-${arch}.tar.gz"
if [ -n "${KERN_RELEASE_URL:-}" ]; then
  # A MIRROR (an internal server, an offline copy): the files of ONE release, so the version has to be
  # named. The signature check below is the same, so a mirror cannot hand over a file the release
  # keys did not sign.
  [ "$ver" != latest ] || err "KERN_RELEASE_URL names a mirror: set KERN_VERSION too (the release it holds)."
  base="${KERN_RELEASE_URL%/}"
elif [ "$ver" = "latest" ]; then
  base="https://github.com/${REPO}/releases/latest/download"
else
  # A release's tag is `v<version>`: KERN_VERSION may be given with or without the `v`.
  base="https://github.com/${REPO}/releases/download/v${ver#v}"
fi
# The checksum this installer carries for that file, when it is this installer's own release.
embedded=""
if [ -n "$script_ver" ] && [ "${ver#v}" = "$script_ver" ]; then
  embedded="$(printf '%s\n' "$script_sums" | awk -v f="$asset" '$2 == f { print $1 }')"
  [ -n "$embedded" ] || err "kern ${script_ver} publishes no ${asset}: this platform is not in that release."
fi

# --- install dir ---
if [ -n "${KERN_INSTALL_DIR:-}" ]; then
  bindir="$KERN_INSTALL_DIR"
elif [ "$(id -u)" = "0" ]; then
  bindir="/usr/local/bin"
else
  bindir="$HOME/.local/bin"
fi

tmp="$(mktemp -d)"
new="${bindir}/.kern-new.$$"
trap 'rm -rf "$tmp"; rm -f "$new"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

info "downloading ${asset} (${ver})"
dl "${base}/${asset}" "${tmp}/${asset}" || err "download failed - is ${ver} published for ${arch}?"

# --- integrity ---
sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | awk '{print $1}'
  else openssl dgst -sha256 -r "$1" | awk '{print $1}'; fi
}
have_sha=""
for t in sha256sum shasum openssl; do
  if command -v "$t" >/dev/null 2>&1; then have_sha=1; break; fi
done
if [ -n "$embedded" ]; then
  # This installer's own release: the checksum written into it, ALWAYS checked.
  [ -n "$have_sha" ] || err "need sha256sum, shasum or openssl to check the download (e.g. apt install coreutils)."
  got="$(sha256_of "${tmp}/${asset}")"
  [ "$got" = "$embedded" ] || err "${asset} is not the file kern ${script_ver} published (expected $embedded, got $got) - not installing."
  info "checksum verified (kern ${script_ver})"
elif [ -n "$have_sha" ] && dl "${base}/${asset}.sha256" "${tmp}/${asset}.sha256" 2>/dev/null; then
  # Another release (KERN_VERSION) or an unstamped installer: the checksum published beside the file.
  want="$(awk '{print $1}' "${tmp}/${asset}.sha256")"
  got="$(sha256_of "${tmp}/${asset}")"
  [ "$want" = "$got" ] || err "checksum mismatch (expected $want, got $got)."
  info "checksum verified"
else
  printf "${DIM}    (skipping checksum verification)${ZZ}\n"
fi

# --- signature (when minisign is installed) ---
# The checksum above only proves the download matches the file next to it, on the same server. The
# signature proves the tarball is a release: made with one of the two keys below, the ones
# `kern self-update` trusts, and naming this file and this machine in its signed comment. Without
# minisign it is said and skipped, as the checksum is without sha256sum.
KERN_RELEASE_KEYS="RWSuYG/qtD8AV5p5IzIqfRuCwh5eJlT7ed5+7lVKrgILE1qvIpPGv+Ej RWRLQt2lFPXXsC0g2+1SPfSmOdjpxJ/f+t5DU+xPOaRNjElnisOR0Uo3"
# EVERY RELEASE FROM 0.51.2 ON IS SIGNED, so one without a signature is refused rather than
# installed: a missing `.minisig` is what a tampered release would look like, and the release
# workflow keeps a release a draft until it is signed. An older release, pinned with KERN_VERSION,
# predates the signatures and is installed with the line saying so.
signed_era=1
case "$ver" in
  latest) ;;
  *)
    v="${ver#v}"
    maj="${v%%.*}"; rest="${v#*.}"; min="${rest%%.*}"; pat="${rest#*.}"; pat="${pat%%[!0-9]*}"
    if [ "$maj" -eq 0 ] 2>/dev/null && { [ "$min" -lt 51 ] || { [ "$min" -eq 51 ] && [ "${pat:-0}" -lt 2 ]; }; }; then
      signed_era=""
    fi
    ;;
esac
if dl "${base}/${asset}.minisig" "${tmp}/${asset}.minisig" 2>/dev/null; then
  if command -v minisign >/dev/null 2>&1; then
    signed=""
    for key in $KERN_RELEASE_KEYS; do
      if minisign -V -q -P "$key" -m "${tmp}/${asset}" -x "${tmp}/${asset}.minisig" >/dev/null 2>&1; then
        signed="$key"
        break
      fi
    done
    [ -n "$signed" ] || err "the signature of ${asset} does not check out with the kern release keys - not installing."
    comment="$(sed -n 's/^trusted comment: //p' "${tmp}/${asset}.minisig")"
    # Each field on its own: one pattern for both needed TWO spaces between them (the first match
    # consumes the one space there is), and refused every release.
    case " $comment " in
      *" target=${arch} "*) ;;
      *) err "the signature of ${asset} is valid but names another machine (${comment}) - not installing." ;;
    esac
    case " $comment " in
      *" file=${asset} "*) ;;
      *) err "the signature of ${asset} is valid but names another file (${comment}) - not installing." ;;
    esac
    # THE VERSION TOO: a validly signed OLDER release served in place of the one asked for is a
    # downgrade. Pinned: it must be that version. Latest: it must be the version the (now verified)
    # binary reports.
    signed_ver="$(printf '%s\n' "$comment" | tr ' ' '\n' | sed -n 's/^version=//p')"
    if [ "$ver" = latest ]; then
      tar -C "$tmp" -xzof "${tmp}/${asset}" kern
      want_ver="$("${tmp}/kern" --version 2>/dev/null | awk '{print $2}')"
      want_ver="${want_ver#v}"
    else
      want_ver="${ver#v}"
    fi
    if [ -z "$signed_ver" ] || [ "$signed_ver" != "$want_ver" ]; then
      err "the signature of ${asset} is valid but names version ${signed_ver:-none}, not ${want_ver:-unknown} - not installing."
    fi
    info "signature verified (${signed_ver})"
  elif [ -n "${KERN_RELEASE_URL:-}" ] && [ -z "$embedded" ]; then
    # A mirror is not github.com over HTTPS: it is trusted through the signature, or through the
    # checksum this installer carries for its own release.
    err "${asset} came from the mirror ${base} and minisign is not installed to check its signature. A mirror is trusted only through the signatures: install minisign, or install from github.com."
  elif [ -n "${KERN_INSTALL_FROM_MAC:-}" ] && [ -n "$embedded" ]; then
    # Inside the Mac's VM: an apt line there read as a command for the Mac (13/12), and the file was
    # just checked against the digest this installer carries for its own release.
    :
  else
    note "signature not checked; for that: apt install minisign (or dnf install minisign)"
  fi
elif [ -n "$signed_era" ]; then
  err "${asset} has no signature (${asset}.minisig), and every release from 0.51.2 on is signed - not installing. If the network dropped, run this again."
else
  printf "${DIM}    (this release predates signatures: none to check)${ZZ}\n"
fi

info "installing to ${bindir}"
tar -C "$tmp" -xzof "${tmp}/${asset}"
# THE NEW FILE TAKES THE OLD ONE'S NAME IN ONE STEP, once it is whole and answers. `install` straight onto `kern`
# removes the old one first and writes the new one under its name: on a full disk that left half a file and no kern,
# and a command given meanwhile failed (MEASURED: 37 in 20 updates).
# What an install ended by `kill -9` or a power cut left; one whose process is there is still at work.
for f in "$bindir"/.kern-new.*; do
  if [ -f "$f" ] && [ ! -d "/proc/${f##*.}" ]; then rm -f "$f"; fi
done
if ! { mkdir -p "$bindir" && install -m755 "${tmp}/kern" "$new"; }; then
  err "kern could not be written in ${bindir} (the line above says why), and what was there is unchanged. Free 20 MB on that disk, or name a folder of yours with KERN_INSTALL_DIR, then run this again."
fi
# KERN_WSL_AS_ROOT: in kern's WSL distro the question is answered as it is, without changing user.
KERN_WSL_AS_ROOT=1 "$new" --version >/dev/null ||
  err "the new kern does not run on this machine (the line above says why), and what was there is unchanged. If ${bindir} is on a disk mounted noexec, name another folder with KERN_INSTALL_DIR."
mv -f "$new" "${bindir}/kern" || err "kern could not be put in ${bindir}, and what was there is unchanged."

info "installed $("${bindir}/kern" --version)"
# Two paths compared as FILES: on Fedora 42+ /usr/local/sbin is a link to /usr/local/bin, so the same
# kern answers under another name.
same_file() {
  [ "$(readlink -f "$1" 2>/dev/null || echo "$1")" = "$(readlink -f "$2" 2>/dev/null || echo "$2")" ]
}
case ":${PATH}:" in
  *":${bindir}:"*)
    # On PATH is not the same as FIRST on PATH. An older kern in /usr/local/bin keeps winning, so
    # `kern --version` reports the old one and the install looks like it did nothing. Say which file
    # actually answers, and only when it is not the one just written.
    winner=$(command -v kern 2>/dev/null || true)
    if [ -n "$winner" ] && ! same_file "$winner" "${bindir}/kern"; then
      printf "${DIM}    note: \`kern\` still resolves to ${winner} ($("$winner" --version 2>/dev/null || echo 'unknown version')) - it comes earlier on your PATH${ZZ}\n"
      printf "${DIM}    to use the one just installed: export PATH=\"${bindir}:\$PATH\"  (or remove ${winner})${ZZ}\n"
    fi
    ;;
  *) printf "${DIM}    ${bindir} is not on your PATH - add:  export PATH=\"${bindir}:\$PATH\"${ZZ}\n" ;;
esac
# Another kern a package manager put elsewhere: two copies would update apart from each other.
for other in /usr/bin/kern /usr/local/bin/kern /home/linuxbrew/.linuxbrew/bin/kern "$HOME/.local/bin/kern"; do
  if [ ! -e "$other" ] || same_file "$other" "${bindir}/kern"; then continue; fi
  by=""
  if command -v dpkg >/dev/null 2>&1 && dpkg -S "$other" >/dev/null 2>&1; then by="apt (remove: sudo apt remove kern)"
  elif command -v rpm >/dev/null 2>&1 && rpm -qf "$other" >/dev/null 2>&1; then by="rpm (remove: sudo dnf remove kern)"
  else case "$other" in */linuxbrew/*) by="Homebrew (remove: brew uninstall getkern/tap/kern)" ;; esac; fi
  if [ -n "$by" ]; then note "note: another kern is installed by ${by} at ${other}"; fi
done
# THE ONE HOST POLICY THAT MAKES THE NEXT COMMAND FAIL, said HERE rather than left for the reader to
# discover from a syscall name. Ubuntu 23.10+ ships `kernel.apparmor_restrict_unprivileged_userns=1`,
# which grants the user namespace and refuses its rootless id map, so no box starts at all. MEASURED
# on a stock Ubuntu 24.04.4 cloud image: install succeeds, and the first command in the README fails.
# The installer cannot fix it (the remedies need root, and this script may be piped into a plain sh),
# but a reader who is told before trying loses a minute instead of an evening.
# AS ROOT THE BOXES START WITHOUT IT, and `kern browser` does not: Chromium's own sandbox makes user
# namespaces inside the box, where the box holds no capability, so the restriction applies to them
# too. MEASURED on the VPS (Ubuntu 24.04, root): boxes ran, `kern browser` stopped until the profile
# was loaded. Said apart, because "no box can start" is false there.
if [ -z "${KERN_INSTALL_FROM_MAC:-}" ] &&
  [ "$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null || echo 0)" = "1" ]; then
  if [ "$(id -u)" = 0 ]; then
    printf "\n${DIM}    note: this host restricts unprivileged user namespaces (Ubuntu 23.10+ default).${ZZ}\n"
    printf "${DIM}    As root boxes start anyway; \`kern browser\` (Chromium's own sandbox, inside a box) needs${ZZ}\n"
    printf "${DIM}    the profile kern carries, which keeps the restriction on for everything else:${ZZ}\n"
    printf "      ${bindir}/kern doctor --apparmor-profile > /etc/apparmor.d/kern && apparmor_parser -r /etc/apparmor.d/kern\n\n"
  else
    printf "\n${DIM}    note: this host restricts unprivileged user namespaces (Ubuntu 23.10+ default),${ZZ}\n"
    printf "${DIM}    which lets the namespace be created and refuses its uid map - no box can start yet.${ZZ}\n"
    printf "${DIM}    install the profile kern carries (\`kern browser\` needs it too), which keeps the restriction${ZZ}\n"
    printf "${DIM}    on for everything else:${ZZ}\n"
    printf "      ${bindir}/kern doctor --apparmor-profile | sudo tee /etc/apparmor.d/kern >/dev/null && sudo apparmor_parser -r /etc/apparmor.d/kern\n"
    printf "${DIM}    then \`${bindir}/kern doctor\` should say ready. Full explanation: \`kern doctor\`.${ZZ}\n\n"
  fi
fi
# THE SELINUX POLICY THAT TAKES THE INTERNET AWAY FROM EVERY STACK, fixed here where it is MEASURED to
# apply and nowhere else. On openSUSE Leap 16 (enforcing, passt-selinux 2025-04) pasta is refused every
# namespace of an unconfined process, with no AVC logged, so no compose service and no one-off box
# reaches the internet; Fedora 45, also enforcing, lets the same call through. kern labelled as a
# container runtime, the type rootless podman runs as, gets through. So: only on an enforcing host with
# pasta, only when kern's own probe says SELinux is why pasta was refused (exit 3), and kept only if the
# probe then succeeds; otherwise the previous label is put back. The label is on this file: a filesystem
# relabel resets it, and running this installer again sets it again.
if [ "$(cat /sys/fs/selinux/enforce 2>/dev/null || echo 0)" = "1" ] && command -v pasta >/dev/null 2>&1; then
  probe=0
  "${bindir}/kern" __pasta-probe 2>"${tmp}/probe.err" || probe=$?
  if [ "$probe" = "3" ]; then
    old="$(stat -c %C "${bindir}/kern" 2>/dev/null || true)"
    if chcon -t container_runtime_exec_t "${bindir}/kern" 2>"${tmp}/chcon.err"; then
      again=0
      "${bindir}/kern" __pasta-probe 2>/dev/null || again=$?
      if [ "$again" = "0" ]; then
        info "SELinux refused pasta a box's namespaces here; kern is now labelled container_runtime_exec_t"
        printf "${DIM}    (the type rootless podman runs as), and stacks and one-offs reach the internet.${ZZ}\n"
        # A chcon label is undone by any restorecon (MEASURED). The rule that survives one is root's: a
        # file-context rule, then `restorecon -F`, which a plain restorecon leaves alone (MEASURED, for a
        # path under /home). A path under /usr/local is written as its /usr equivalent, which is what
        # semanage itself demands there ("conflicts with equivalency rule '/usr/local /usr'").
        spec="$(realpath "${bindir}/kern" 2>/dev/null || echo "${bindir}/kern")"
        case "$spec" in /usr/local/*) spec="/usr/${spec#/usr/local/}" ;; esac
        # Found where the SELinux tools live, not only on PATH: a PATH without /usr/sbin (an `env PATH=`
        # under sudo) hid semanage and sent a root install down the user branch (MEASURED).
        sel_tool() {
          command -v "$1" 2>/dev/null && return 0
          for d in /usr/sbin /sbin; do
            if [ -x "$d/$1" ]; then echo "$d/$1"; return 0; fi
          done
          return 1
        }
        semanage_bin="$(sel_tool semanage || true)"
        restorecon_bin="$(sel_tool restorecon || true)"
        if [ "$(id -u)" = "0" ] && [ -n "$semanage_bin" ] && [ -n "$restorecon_bin" ]; then
          if { "$semanage_bin" fcontext -a -t container_runtime_exec_t "$spec" 2>/dev/null ||
               "$semanage_bin" fcontext -m -t container_runtime_exec_t "$spec" 2>/dev/null; } &&
             "$restorecon_bin" -F "${bindir}/kern" 2>/dev/null &&
             stat -c %C "${bindir}/kern" 2>/dev/null | grep -q ':container_runtime_exec_t:'; then
            printf "${DIM}    kept by a file-context rule for ${spec}, so a relabel leaves it in place.${ZZ}\n"
          else
            chcon -t container_runtime_exec_t "${bindir}/kern" 2>/dev/null || true
            printf "${DIM}    a relabel resets it (the file-context rule could not be added); running this${ZZ}\n"
            printf "${DIM}    installer again sets it again, and \`kern doctor\` says when it is gone.${ZZ}\n"
          fi
        else
          printf "${DIM}    a relabel resets it; to keep it across one, as root:${ZZ}\n"
          printf "      sudo semanage fcontext -a -t container_runtime_exec_t '%s' && sudo restorecon -F '%s'\n" "$spec" "${bindir}/kern"
          printf "${DIM}    (or run this installer again; \`kern doctor\` says when it is gone).${ZZ}\n"
        fi
      else
        if [ -n "$old" ]; then chcon "$old" "${bindir}/kern" 2>/dev/null || true; fi
        printf "\n${DIM}    note: SELinux refuses pasta a box's namespaces here, and labelling kern as a container${ZZ}\n"
        printf "${DIM}    runtime did not change it, so the label was put back. Stacks and one-offs have no${ZZ}\n"
        printf "${DIM}    internet; \`${bindir}/kern doctor\` shows pasta's own words.${ZZ}\n\n"
      fi
    else
      printf "\n${DIM}    note: SELinux refuses pasta a box's namespaces here, so stacks and one-offs have no${ZZ}\n"
      printf "${DIM}    internet. The fix is to label kern as a container runtime, and this host does not${ZZ}\n"
      printf "${DIM}    define that type yet: install container-selinux (podman brings it), then run this${ZZ}\n"
      printf "${DIM}    installer again. chcon said: %s${ZZ}\n\n" "$(head -c 200 "${tmp}/chcon.err")"
    fi
  fi
fi
if [ -z "${KERN_INSTALL_FROM_MAC:-}" ]; then
  note "next: kern doctor"
  note "try:  kern run --rm alpine echo hello"
fi
