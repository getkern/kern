#!/bin/sh
# ADD of an archive made to do harm: nothing is written outside the image, and the build fails or the image holds only what
# may be there. Names with `..`, absolute names, links that lead out and are then written through, devices, setuid, a file
# cut in the middle, a bomb. COPY, and ADD of a URL, open nothing. Each in a layered build and in one without layers.
# KERN=kern [WAYS=flat] sh tests/field/add-hostile-archive.sh     (exit 1 = something got out, or a bad archive was taken for a good one)
[ -n "${BASH_VERSION:-}" ] || exec bash --posix "$0" "$@"; set -o pipefail
K=${KERN:-kern}; I=${IMAGE:-busybox:1.36}; bad=0; URL=${URL:-https://github.com/getkern/kern/releases/download/v0.63.8/kern-x86_64-unknown-linux-musl.tar.gz}; D=$(mktemp -d "$HOME/kern-hostile.XXXXXX") || exit 1; T=hostile$$
"$K" pull "$I" >/dev/null 2>&1; "$K" save "$I" -o "$D/image.tar" >/dev/null 2>&1; mkdir "$D/cache" "$D/c" "$D/out"; export XDG_CACHE_HOME="$D/cache"
cleanup() { "$K" rmi "$T:1" "$I" >/dev/null 2>&1; chmod -R u+w "${D:?}"; rm -rf "${D:?}"; }; trap cleanup EXIT
cd "$D" || exit 1; "$K" load -i image.tar >/dev/null 2>&1 || { echo "SKIP: no $I here"; exit 77; }
echo mine >out/file; chmod 644 out/file
python3 -I - "$D" <<'P' || exit 1
import io, os, sys, tarfile
D = sys.argv[1]; out = D + "/out"; up = "../" * 40
def tar(name, *members):
    with tarfile.open(f"{D}/c/{name}.tar", "w") as t:
        for m in members:
            i = tarfile.TarInfo(m["n"]); i.type = m.get("t", tarfile.REGTYPE); i.mode = m.get("m", 0o644)
            i.linkname = m.get("l", ""); i.devmajor, i.devminor = m.get("d", (0, 0)); b = m.get("b", b"")
            i.size = len(b); t.addfile(i, io.BytesIO(b))
S, H, DIR, X = tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.DIRTYPE, b"evil\n"
good = dict(n="good", b=b"good\n")
tar("dotdot", good, dict(n=up + out[1:] + "/evil", b=X))
tar("dotdot-inside", good, dict(n="a/../../evil", b=X))
tar("absolute", good, dict(n=out + "/evil", b=X))
tar("symlink-out", good, dict(n="l", t=S, l=out), dict(n="l/evil", b=X))
tar("symlink-out-relative", good, dict(n="l", t=S, l=up + out[1:]), dict(n="l/evil", b=X))
tar("symlink-chain", good, dict(n="a", t=S, l="b"), dict(n="b", t=S, l=out), dict(n="a/evil", b=X))
tar("symlink-file", good, dict(n="f", t=S, l=out + "/file"), dict(n="f", b=X))
tar("symlink-dir-then-dir", good, dict(n="l", t=S, l=out), dict(n="l", t=DIR, m=0o777), dict(n="l/evil", b=X))
tar("hardlink-out", good, dict(n="h", t=H, l=out + "/file"), dict(n="h", b=X))
tar("hardlink-dotdot", good, dict(n="h", t=H, l=up + out[1:] + "/file"))
tar("hardlink-through", good, dict(n="l", t=S, l=out), dict(n="h", t=H, l="l/file"), dict(n="h", b=X))
tar("over-image-link", good, dict(n="hostlink/evil", b=X))
tar("device", good, dict(n="sda", t=tarfile.BLKTYPE, m=0o666, d=(259, 0)), dict(n="mem", t=tarfile.CHRTYPE, m=0o666, d=(1, 1)))
tar("fifo", good, dict(n="pipe", t=tarfile.FIFOTYPE))
tar("setuid", good, dict(n="su", m=0o6755, b=b"#!/bin/sh\nid -u\n"))
tar("whiteout", good, dict(n=".wh.bin"), dict(n=".wh..wh..opq"), dict(n="bin/.wh.sh"))
tar("newline", good, dict(n="a\n/evil\x1b[2J", b=X))
tar("full", good, dict(n="big", b=os.urandom(3 << 20)))
whole = open(f"{D}/c/full.tar", "rb").read(); open(f"{D}/c/cut.tar", "wb").write(whole[: len(whole) // 2])
import gzip
open(f"{D}/c/cut.tar.gz", "wb").write(gzip.compress(whole)[: len(whole) // 2])
z = bytearray(gzip.compress(whole)); z[len(z) // 2] ^= 255; open(f"{D}/c/damaged.tar.gz", "wb").write(z)
i = tarfile.TarInfo("zeros"); i.size = 60 << 30
with gzip.open(f"{D}/c/bomb.tar.gz", "wb", 1) as g:
    g.write(i.tobuf(tarfile.GNU_FORMAT)); b = bytes(1 << 20)
    for _ in range(3000): g.write(b)
P
build() { # FLAT NAME DOCKERFILE-LINE
  printf 'FROM %s\nRUN ln -s %s /hostlink\n%s\n' "$I" "$D/out" "$3" >F
  env ${1:+KERN_BUILD_FLAT=1} timeout 120 "$K" build -t "$T:1" -f F c >log 2>&1; }
inside() { "$K" run --rm --pull never "$T:1" sh -c "$1" 2>&1; }
strays() { find . /tmp -maxdepth 6 -name 'evil*' -not -path './cache/kern/images/*/*' 2>/dev/null; ls -d "$HOME"/evil* 2>/dev/null; }
{ echo; strays; } >before
safe() { # NAME: nothing got out: not in the folder it aimed at, not beside the images, not in the context
  s=$(ls -A out | tr '\n' ' '); [ "$s$(cat out/file)$(stat -c %a:%h out/file)" = "file mine644:1" ] || { echo "FAIL $1: OUT OF THE IMAGE: $s $(ls -l out)"; bad=1; }
  e=$(strays | grep -vxF -f before); [ -z "$e" ] || { echo "FAIL $1: left at $e"; bad=1; }; }
check() { # WAY NAME ok|refused|either FILE [QUESTION ANSWER]
  build "${1#layered}" "$2" "ADD $4 /in/"; rc=$?; safe "$1 $2"
  [ "$rc" != 124 ] || { echo "FAIL $1 $2: it hangs"; bad=1; }
  case $3 in refused) [ $rc != 0 ] || { echo "FAIL $1 $2: taken for a good one: $(inside 'ls -laR /in' | head -20)"; bad=1; } ;;
    ok) [ $rc = 0 ] || { echo "FAIL $1 $2: $(tail -2 log)"; bad=1; } ;; esac
  grep -q "panicked" log && { echo "FAIL $1 $2: $(grep panicked log)"; bad=1; }
  [ $rc != 0 ] || [ -z "${5:-}" ] || { got=$(inside "$5" | tr '\n' ' '); [ "$got" = "$6" ] || { echo "FAIL $1 $2: \"$got\", not \"$6\""; bad=1; }; }
  echo "$1 $2: exit $rc $([ $rc = 0 ] || tail -1 log | tr -d '\033' | cut -c1-170)"; }
for way in ${WAYS:-layered flat}; do
  for a in dotdot dotdot-inside absolute symlink-out symlink-out-relative symlink-chain hardlink-out hardlink-dotdot hardlink-through symlink-file symlink-dir-then-dir newline whiteout device; do check $way $a either $a.tar 'test -e /bin/sh && echo sh' 'sh '; done
  for a in cut.tar cut.tar.gz damaged.tar.gz bomb.tar.gz; do check $way $a refused $a; done
  check $way fifo either fifo.tar
  check $way setuid ok setuid.tar 'stat -c %a:%u /in/su' '6755:0 '
  # Onto a link of the image that names a folder of the computer: it is the image's own folder of that name.
  build "${way#layered}" over 'ADD over-image-link.tar /'; echo "$way over-image-link: exit $?"; safe "$way over-image-link"
  build "${way#layered}" over 'ADD setuid.tar /hostlink/'; echo "$way into-image-link: exit $?"; safe "$way into-image-link"
  build "${way#layered}" url "ADD $URL /in/" && [ "$(inside 'ls /in' | tr '\n' ' ')" = "${URL##*/} " ] && echo "ok   $way ADD of a URL opens nothing" || { echo "FAIL $way URL: $(tail -1 log)"; bad=1; }
  build "${way#layered}" copy 'COPY dotdot.tar full.tar /in/' && [ "$(inside 'ls /in' | tr '\n' ' ')" = "dotdot.tar full.tar " ] && echo "ok   $way COPY opens nothing" || { echo "FAIL $way COPY: $(inside 'ls /in')"; bad=1; }; safe "$way copy"
done
[ "$bad" = 0 ] && echo "ok   nothing got out"
exit $bad
