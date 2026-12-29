#!/bin/bash
# On a Mac: a date set right after a file is written stays (Lima wrote the old one back), a change is still heard in the
# VM, and a link replaced meanwhile gives nothing of the VM's away. In a Lima VM of its own, deleted by name
# at the end; the step is install.sh's own, taken from it.
#   tests/installer/mac-lima-notices.sh KERN      KERN: the kern for linux arm64. About three minutes.
#   STEP=no: without the step, as before it: the dates must be RED.
set -uo pipefail
here=$(cd "$(dirname "$0")/../.." && pwd)
[ "$(uname -s)" = Darwin ] && command -v limactl >/dev/null || { echo "skipped: a Mac with Lima is needed"; exit 77; }
[ -f "${1:-}" ] || { echo "usage: $0 KERN (the kern for linux arm64)" >&2; exit 2; }
vm="kern-notices-$$"; top=$(mktemp -d /private/tmp/kern-notices.XXXXXX) || exit 1; bad=0
end() {
  echo "deleting the Lima VM $vm and $top"
  limactl delete -f --tty=false "$vm" >/dev/null 2>&1
  rm -f "$top"/{kern,app.js,stop,hear.py,dates.py,swap.py,heard,step.sh,made}; rmdir "$top" || bad=1
}
trap 'end; exit 1' INT TERM
red() { echo "RED: $*"; bad=1; }
in_vm() { limactl shell --workdir / "$vm" sudo "$@"; }
note() { red "the step said: $*"; }

cp "$1" "$top/kern"; chmod 755 "$top/kern"
sed -n '/^  # A CHANGE ON THE MAC, TOLD WITHOUT/,/^    note "Lima.s notices/p' "$here/install.sh" > "$top/step.sh"
[ "$(wc -l < "$top/step.sh")" -gt 10 ] || { echo "RED: the step is not in install.sh"; end; exit 1; }

cat > "$top/hear.py" <<'P'
import ctypes, os, struct, sys, time
l = ctypes.CDLL(None); d = sys.argv[1]; i = l.inotify_init1(0o4000)
f = l.inotify_add_watch(i, (d + "/app.js").encode(), 6); l.inotify_add_watch(i, d.encode(), 6); own = near = 0
until = time.time() + 60; open(d + "/heard", "w").close()
while not os.path.exists(d + "/stop") and time.time() < until:
    try: b = os.read(i, 1 << 20)
    except BlockingIOError: time.sleep(.01); continue
    o = 0
    while o < len(b):
        w, m, c, n = struct.unpack_from("iIII", b, o); name = b[o + 16:o + 16 + n].rstrip(b"\0"); o += 16 + n
        own += w == f; near += name == b"app.js"
open(d + "/heard", "w").write(f"{own} {near}\n")
P
cat > "$top/dates.py" <<'P'
import os, random, sys, time
d = sys.argv[1]; n = bad = i = 0; end = time.time() + 20; WANT = 981173140
while time.time() < end:
    fs = []
    for _ in range(16):
        i += 1; fd = os.open(f"{d}/d{i}", os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o640); os.write(fd, b"a" * 5000)
        fs.append((time.perf_counter() + random.uniform(0, .06), fd, i))
    for at, fd, j in sorted(fs):
        time.sleep(max(0, at - time.perf_counter())); os.utime(fd, (1, WANT))
    time.sleep(.06)
    for at, fd, j in fs: n += 1; bad += int(os.fstat(fd).st_mtime) != WANT; os.close(fd); os.unlink(f"{d}/d{j}")
print(bad, n)
P
# WHAT A CONTAINER CAN DO in a shared folder: `f` is a link, replaced in one step, by turns to a folder beside it and to
# one of the VM's (of user 1234: a Mac's file is root's to root), while root sets the date of `f/x` by name, which is what Lima's agent does.
cat > "$top/swap.py" <<'P'
import os, subprocess as sp, sys
d = sys.argv[1]; own = "/var/lib/kern-notices-test"; os.mkdir(own, 0o700); x = own + "/x"; open(x, "w").close(); os.chown(x, 1234, 1234)
os.mkdir(d + "/r"); open(d + "/r/x", "w").close(); os.symlink("r", d + "/f")
swap = sp.Popen([sys.executable, "-c", """
import os, sys, time
d, own = sys.argv[1:]; end = time.time() + 20
while time.time() < end:
    for to in (own, "r"): os.symlink(to, d + "/l"); os.rename(d + "/l", d + "/f")
""", d, own])
tell = sp.run(["kern", "__lima-notices", sys.executable, "-c", """
import os, sys, time
n = given = 0; end = time.time() + 18
while time.time() < end:
    try: os.utime(sys.argv[1] + "/f/x", (1, 1)); n += 1
    except OSError: pass
    if os.stat(sys.argv[2]).st_uid != 1234: given += 1; os.chown(sys.argv[2], 1234, 1234)
print(given, n)
""", d, x], capture_output=True, text=True)
swap.wait()
for p in (x, d + "/r/x", d + "/f"): os.unlink(p)
os.rmdir(own); os.rmdir(d + "/r")
print(tell.stdout.strip() or "x 0", tell.stderr.strip()[-200:])
P

limactl start --tty=false --name="$vm" --cpus 2 --memory 2 --mount-only "$top:w" --mount-inotify template:default > "$top/made" 2>&1 ||
  { tail -3 "$top/made"; echo "RED: no Lima VM"; end; exit 1; }
in_vm install -m755 "$top/kern" /usr/local/bin/kern || red "kern was not put in the VM"
in_vm /usr/local/bin/kern --version
if [ "${STEP:-yes}" = yes ]; then
  # shellcheck source=/dev/null
  . "$top/step.sh"
  limactl stop --tty=false "$vm" >/dev/null 2>&1; limactl start --tty=false "$vm" >/dev/null 2>&1 || red "the VM did not start again"
  in_vm systemctl show lima-guestagent -p ExecStart | grep "kern __lima-notices" >/dev/null || red "after a start Lima's own command is run"
fi

: > "$top/app.js"; in_vm timeout 90 python3 -I "$top/hear.py" "$top" & hear=$!
for _ in $(seq 100); do [ -e "$top/heard" ] && break; sleep .1; done
read -r lost of <<<"$(python3 -I "$top/dates.py" "$top")"
echo "dates set after a write and lost: $lost of $of"
[ "${of:-0}" -ge 1000 ] && [ "$lost" -eq 0 ] || red "dates"
for i in 1 2 3 4 5; do echo "$i" > "$top/app.js"; sleep .5; done; sleep 1; : > "$top/stop"; wait "$hear"
read -r own near < "$top/heard"; echo "five changes on the Mac, heard in the VM: on the file $own, in its folder $near"
[ "${own:-0}" -ge 5 ] && [ "${near:-0}" -ge 5 ] || red "changes not heard"
read -r given times said <<<"$(in_vm python3 -I "$top/swap.py" "$top")"
echo "a link replaced under $times notices: the VM's file given away $given times $said"
[ "${times:-0}" -ge 1000 ] && [ "${given:-x}" = 0 ] || red "a file of the VM's was given away, or too few notices"
end; [ "$bad" = 0 ] && echo "ok"; exit "$bad"
