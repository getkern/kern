#!/bin/bash
# An update never leaves the user without a `kern` that works: the new file takes the old one's name in one step, on Linux
# and on a Mac. When it cannot be written (a full disk, a folder that is not yours) the old one stays and the words say
# what to do. And a `kern` command that is running on a Mac while kern is updated ends as it began.
# With releases made here and a stand-in for Lima; on Linux or a Mac.
set -uo pipefail
here=$(cd "$(dirname "$0")/../.." && pwd); top=$(mktemp -d "${TMPDIR:-/tmp}/kern-swap.XXXXXX") || exit 1; bad=0
red() { echo "RED: $*"; bad=1; }
unset LIMA_HOME KERN_VM KERN_LIMA_ARGS KERN_INSTALL_FROM_MAC
export HOME="$top/home" ON="$top/on" GO="$top/go"
mkdir -p "$HOME/.kern/lima/bin" "$HOME/.lima/kern" "$top/linux" "$top/mac" "$top/full" "$top/rel" "$top/dir"

# --- Linux: `uname` says Linux x86_64, the release is a script (0.51.0, from before the signatures) ---
printf '#!/bin/sh\ncase "${1:-}" in -m) echo x86_64 ;; *) echo Linux ;; esac\n' > "$top/linux/uname"
printf '#!/bin/sh\necho kern 0.51.0\n' > "$top/rel/kern"; chmod 755 "$top/rel/kern"
tar -C "$top/rel" -czf "$top/rel/kern-x86_64-unknown-linux-musl.tar.gz" kern
( cd "$top/rel" && { sha256sum kern-*.gz 2>/dev/null || shasum -a 256 kern-*.gz; } > kern-x86_64-unknown-linux-musl.tar.gz.sha256 )
mkdir "$top/other"; tar -C "$top/rel" --owner=1234 --group=1234 -czf "$top/other/kern-x86_64-unknown-linux-musl.tar.gz" kern 2>/dev/null &&
  ( cd "$top/other" && sha256sum kern-*.gz > kern-x86_64-unknown-linux-musl.tar.gz.sha256 ) # GNU tar's words; only Linux reads it
# A full disk, as coreutils' `install` meets it: the old name is removed, half of the new file is written.
cat > "$top/full/install" <<'STUB'
#!/bin/sh
for a in "$@"; do to=$a; done
rm -f "$to"; printf '#!/bin/sh\nexit 1\n' > "$to"
echo "install: error writing '$to': No space left on device" >&2; exit 1
STUB
chmod 755 "$top/linux/uname" "$top/full/install"
linux() { PATH="$1$top/linux:/usr/bin:/bin" KERN_VERSION=v0.51.0 KERN_RELEASE_URL="file://$top/rel" KERN_INSTALL_DIR="$top/dir" sh "$here/install.sh" > "$top/said" 2>&1 </dev/null; }
old() { printf '#!/bin/sh\necho kern old\n' > "$top/dir/kern"; chmod 755 "$top/dir/kern"; }
only() { [ "$(ls -A "$top/dir")" = kern ] || red "$1: left in the folder: $(ls -A "$top/dir" | tr '\n' ' ')"; }

old; linux "" || { red "the update failed"; tail -5 "$top/said"; }
[ "$("$top/dir/kern")" = "kern 0.51.0" ] || red "not updated"; only update
old; linux "$top/full:" && red "a full disk: the install says it worked"
[ "$("$top/dir/kern" 2>&1)" = "kern old" ] || red "a full disk: the old kern does not work any more"; only "a full disk"
grep -q "^error: .*Free" "$top/said" || { red "a full disk: no word on what to do"; tail -2 "$top/said"; }
# Ended midway, with half of the file written. What a `kill -9` leaves goes at the next install.
for sig in KILL TERM INT; do
  printf '#!/bin/sh\nfor a in "$@"; do to=$a; done\nrm -f "$to"; echo half > "$to"; kill -%s "$PPID"; sleep 1\n' "$sig" > "$top/full/install"
  old; linux "$top/full:" && red "$sig midway: the install says it worked"
  [ "$("$top/dir/kern" 2>&1)" = "kern old" ] || red "$sig midway: the old kern does not work any more"
  [ "$sig" = KILL ] || only "$sig midway"
done
linux "" || red "the install after one that was ended"; only "the install after one that was ended"
# A new kern that does not run here.
printf '#!/bin/sh\nfor a in "$@"; do to=$a; done\nrm -f "$to"; printf "#!/bin/sh\\nexit 1\\n" > "$to"; chmod 755 "$to"\n' > "$top/full/install"
old; linux "$top/full:" && red "a new kern that does not run: the install says it worked"
[ "$("$top/dir/kern" 2>&1)" = "kern old" ] || red "a new kern that does not run took the old one's place"; only "a new kern that does not run"
if [ "$(id -u)" != 0 ]; then
  old; chmod 555 "$top/dir"; linux "" && red "a folder not writable: the install says it worked"; chmod 755 "$top/dir"
  [ "$("$top/dir/kern")" = "kern old" ] || red "a folder not writable: the old kern does not work any more"; only "a folder not writable"
  grep -q "^error: .*KERN_INSTALL_DIR" "$top/said" || { red "a folder not writable: no word on what to do"; tail -2 "$top/said"; }
fi

# Root in a container that knows no other user: the owner written in the release's archive does not exist there.
if unshare -r true 2>/dev/null && [ "$(id -u)" != 0 ]; then
  old; PATH="$top/linux:/usr/bin:/bin" KERN_VERSION=v0.51.0 KERN_RELEASE_URL="file://$top/other" KERN_INSTALL_DIR="$top/dir" \
    unshare -r sh "$here/install.sh" > "$top/said" 2>&1 </dev/null || { red "root in a container: the install failed"; tail -3 "$top/said"; }
  [ "$("$top/dir/kern")" = "kern 0.51.0" ] || red "root in a container: not updated"
fi

# --- a Mac: `kern compose up` is on in one terminal while kern is updated in another ---
printf '#!/bin/sh\ncase "${1:-}" in -m) echo arm64 ;; *) echo Darwin ;; esac\n' > "$top/mac/uname"
printf 'mountInotify: true\n' > "$HOME/.lima/kern/lima.yaml"; : > "$ON"
cat > "$HOME/.kern/lima/bin/limactl" <<'STUB'
#!/bin/sh
case "$*" in
  *--help*) echo "--tty --mount-inotify --rosetta --timeout --set" ;;
  "list -q") echo kern ;;
  list*) echo Running ;;
  *"'compose' 'up'"*) : > "$GO"; n=0; while [ -e "$GO" ] && [ "$n" -lt 300 ]; do sleep .1; n=$((n + 1)); done; echo up-ended; exit 7 ;;
  *) echo kern-stub ;;
esac
STUB
chmod 755 "$top/mac/uname" "$HOME/.kern/lima/bin/limactl"
mac() { PATH="$top/mac:/usr/bin:/bin" sh "$1" > "$top/said" 2>&1 </dev/null || { red "the Mac install failed"; tail -5 "$top/said"; }; }
mac "$here/install.sh"; echo $$ > "$HOME/.lima/kern/ha.pid"; k="$HOME/.local/bin/kern"
# By bash, which is a Mac's /bin/sh, and reads a script from the disk as it goes.
PATH="$top/mac:/usr/bin:/bin" bash "$k" compose up > "$top/up" 2>&1 </dev/null & up=$!
n=0; while [ ! -e "$GO" ] && [ "$n" -lt 100 ]; do sleep .1; n=$((n + 1)); done
[ -e "$GO" ] || red "compose up did not start"
# The next release's file is not this one's: a line more at the top moves all the others.
awk '/^    printf .%s.n. .#!\/bin\/sh.$/ { print; print "    printf \"%s\\n\" \"# another release, whose file is longer than the one before it by this line and by nothing else\""; next } { print }' \
  "$here/install.sh" > "$top/next.sh"
cmp -s "$here/install.sh" "$top/next.sh" && red "the next release is the same file"
mac "$top/next.sh"; grep -q "another release" "$k" || red "the Mac's kern is not the new one"
rm -f "$GO"; wait "$up"; rc=$?
{ [ "$rc" = 7 ] && [ "$(cat "$top/up")" = up-ended ]; } || { red "the command that was on: exit $rc, not 7, and it says:"; head -5 "$top/up"; }
[ "$(ls -A "$HOME/.local/bin")" = kern ] || red "left beside the Mac's kern: $(ls -A "$HOME/.local/bin" | tr '\n' ' ')"

# `kern self-update` of Homebrew's kern on a Mac asks for the tap's new formula first. (A real brew would answer for the
# stand-in, so only where there is none.)
if [ ! -e /opt/homebrew/bin/brew ] && [ ! -e /usr/local/bin/brew ]; then
  printf '#!/bin/sh\necho "$*" >> "%s/brewed"\n[ "$1" = --prefix ] && echo "%s/prefix"\n[ "$1" != update ]\n' "$top" "$top" > "$top/mac/brew"
  mkdir -p "$top/prefix/bin"; printf '#!/bin/sh\necho "kern $1"\n' > "$top/prefix/bin/kern"; chmod 755 "$top/mac/brew" "$top/prefix/bin/kern"
  export KERN_INSTALL_DIR="$HOME/.kern/brew"; mac "$here/install.sh"; unset KERN_INSTALL_DIR
  # Its `brew update` fails, as one does for somebody else's tap that is gone: the upgrade is tried all the same.
  PATH="$top/mac:/usr/bin:/bin" sh "$HOME/.kern/brew/kern" self-update > "$top/said" 2>&1 </dev/null || red "Homebrew's kern: self-update failed"
  [ "$(tr '\n' ';' < "$top/brewed")" = "update;upgrade getkern/tap/kern;--prefix;" ] || red "Homebrew's kern: it asked brew for: $(tr '\n' ';' < "$top/brewed")"
fi
[ "$bad" = 0 ] && echo "ok"
echo "removing $top"; rm -rf "${top:?}"; exit "$bad"
