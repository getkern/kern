#!/bin/bash
# An install over a Lima VM that is there and stopped, as after `brew upgrade`: Lima's "Do you want to start the instance
# now?" is never reached, on a terminal or not, by install.sh or by the `kern` it writes; nothing of the VM is edited that
# need not be; and Homebrew's `kern --version` says what is true. With a stand-in for Lima, on Linux or a Mac.
set -uo pipefail
here=$(cd "$(dirname "$0")/../.." && pwd); top=$(mktemp -d "${TMPDIR:-/tmp}/kern-no-question.XXXXXX") || exit 1; bad=0
red() { echo "RED: $*"; bad=1; }
export HOME="$top/home" LOG="$top/log" ON="$top/on" TOP="$top"
unset LIMA_HOME KERN_VM KERN_INSTALL_DIR KERN_VERSION KERN_LIMA_ARGS
mkdir -p "$HOME/.kern/lima/bin" "$HOME/.lima/kern" "$top/bin"
printf 'mountInotify: true\n' > "$HOME/.lima/kern/lima.yaml"
printf '#!/bin/sh\ncase "${1:-}" in -m) echo arm64 ;; *) echo Darwin ;; esac\n' > "$top/bin/uname"
# WHAT LIMA 2.3.2 DOES of a VM that is stopped (measured, 28/12).
cat > "$HOME/.kern/lima/bin/limactl" <<'STUB'
#!/bin/sh
{ printf 'CALL'; for a in "$@"; do printf ' [%s]' "$a"; done; printf '\n'; } >> "$LOG"
case "$*" in
  *--help*) echo "--tty --mount-inotify --rosetta --timeout --set"; exit 0 ;;
  "list -q") echo kern; exit 0 ;;
  list*) if [ -e "$ON" ]; then echo Running; else echo Stopped; fi; exit 0 ;;
  start*) : > "$ON"; exit 0 ;;
  stop*) rm -f "$ON"; exit 0 ;;
  shell*)
    [ -e "$ON" ] && { [ "$*" = "${*#*test -e}" ] && echo kern-stub; exit 0; }
    case "$*" in *--tty=false*) ;; *) [ -t 1 ] && { echo "ASKED" >> "$LOG"; echo "Do you want to start the instance now?"; } ;; esac
    echo "is stopped" >&2; exit 1 ;;
esac
STUB
chmod +x "$HOME/.kern/lima/bin/limactl" "$top/bin/uname"
# With a terminal or without; 60 s at most.
cat > "$top/on.py" <<'P'
import os, pty, select, signal, subprocess as sp, sys, time
if sys.argv[1] == "none":
    r = sp.run(sys.argv[2:], stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.STDOUT, timeout=60)
    os.write(1, r.stdout); sys.exit(r.returncode)
pid, fd = pty.fork()
if pid == 0: os.execvp(sys.argv[2], sys.argv[2:])
end = time.time() + 60; status = None
while True:
    # THE COMMAND'S END is what is waited for: on a Mac the terminal of one that ended says nothing.
    if status is None: done, st = os.waitpid(pid, os.WNOHANG); status = st if done else None
    more = select.select([fd], [], [], .05)[0]
    try: b = os.read(fd, 65536) if more else b""
    except OSError: b = b""
    os.write(1, b)
    if status is not None and not b: sys.exit(status >> 8 or status & 127)
    if time.time() > end: os.kill(pid, signal.SIGTERM); os.waitpid(pid, 0); print("still waiting after 60 s"); sys.exit(1)
P
for how in none terminal; do
  rm -f "$ON" "$LOG"
  PATH="$top/bin:/usr/bin:/bin" python3 -I "$top/on.py" "$how" sh "$here/install.sh" > "$top/said" 2>&1 </dev/null || { red "$how: the install failed"; tail -5 "$top/said"; }
  grep -q ASKED "$LOG" && red "$how: Lima asked, in the install"
  # The first of the two installs is the first time here: no `kern` yet. The home folder is said then, once.
  want=0; [ "$how" = none ] && want=1
  [ "$(grep -c "^Containers can use the files in your home folder" "$top/said")" = "$want" ] || red "$how: the line on the home folder, not $want times"
  grep -q "\[edit\]" "$LOG" && red "$how: the VM was edited"
  first=$(grep -n "CALL \[start\] \[--tty=false\]" "$LOG" | head -1 | cut -d: -f1); look=$(grep -v -- --help "$LOG" | grep -c "\[shell\]")
  [ -n "$first" ] && [ "$look" -gt 0 ] || red "$how: the VM was not started, or never used"
  grep "CALL \[shell\]" "$LOG" | grep -v -- "--help" | grep -v "\[--tty=false\]" >/dev/null && red "$how: a call Lima may ask at"
  # THE `kern` IT WROTE, when Lima's host agent is there and the VM is not: the one that would ask.
  rm -f "$ON" "$LOG"; echo $$ > "$HOME/.lima/kern/ha.pid"
  PATH="$top/bin:/usr/bin:/bin" python3 -I "$top/on.py" "$how" "$HOME/.local/bin/kern" ps > "$top/said" 2>&1 </dev/null
  grep -q "\[shell\]" "$LOG" 2>/dev/null || red "$how: kern called nothing"
  grep -q ASKED "$LOG" && red "$how: Lima asked, at a command"
  rm -f "$HOME/.lima/kern/ha.pid"
done
# HOMEBREW'S `kern --version`, before anything is set up: with a VM there, and with none.
sed -n '/<<~SH$/,/^      SH$/p' "$here/packaging/homebrew/kern.rb.in" | sed '1d;$d;s/^        //;s/#{version}/9.9.9/' > "$top/brew-kern"
[ -s "$top/brew-kern" ] || red "no kern in the formula"
said=$(sh "$top/brew-kern" --version 2>&1); echo "$said"
case "$said" in *"your images and volumes are kept"*) ;; *) red "with a VM there" ;; esac
case "$said" in *"sets it up"*) red "with a VM there: said to be made" ;; esac
said=$(KERN_VM=none-such sh "$top/brew-kern" --version 2>&1)
case "$said" in *"the next command sets it up"*) ;; *) red "with no VM" ;; esac
[ "$bad" = 0 ] && echo "ok"
echo "removing $top"; rm -rf "${top:?}"; exit "$bad"
