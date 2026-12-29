#!/bin/sh
# ADD of an archive of the context opens it, as docker does: by what the file is and not by its name, plain, gzip, bzip2, xz
# and zstd, layered and flat. COPY of the same file, and ADD of anything else, copies it.
# KERN=kern sh tests/field/add-opens-an-archive.sh     (exit 1 = an image does not hold what its lines say)
[ -n "${BASH_VERSION:-}" ] || exec bash --posix "$0" "$@"; set -o pipefail
K=${KERN:-kern}; I=${IMAGE:-busybox:1.36}; bad=0; D=$(mktemp -d "$HOME/kern-add.XXXXXX") || exit 1; T=add$$
cleanup() { for i in l f lk fk; do "$K" rmi "$T-$i:1" >/dev/null 2>&1; done; chmod -R u+w "${D:?}"; rm -rf "${D:?}"; }; trap cleanup EXIT
cd "$D" || exit 1; mkdir -p c src/deep/er src/etc; echo one >src/deep/er/one; echo two >src/two; chmod 640 src/two; ln -s two src/link; echo tarred >src/etc/tarred
printf '#!/bin/sh\necho ran\n' >src/run; chmod 755 src/run; ln src/two src/hard
t() { tar --owner=1000 --group=1000 --numeric-owner -C src "$@"; }
t -cf c/plain . ; gzip -c c/plain >c/a.tar.gz; cp c/a.tar.gz c/no-name-says-it; echo "not a tar" | gzip -c >c/text.gz; : >c/empty
comp="gz"; for z in bzip2:bz2 xz:xz zstd:zst; do command -v "${z%:*}" >/dev/null && { "${z%:*}" -c c/plain >"c/a.tar.${z#*:}"; comp="$comp ${z#*:}"; } || echo "note: no ${z%:*} here, its archive is not tried"; done
# members with no line for the directory they are in: an image's directory keeps its owner and its mode, and its links are gone through
t -cf c/nodirs deep/er/one etc/tarred; mkdir b; mkdir b/bin b/home b/home/u; echo tool >b/bin/tool; echo mine >b/home/u/mine; tar -C b -cf c/thelink bin/tool home/u/mine
head -c 700 c/plain >c/cut; mkdir evil; echo x >evil/x; tar -P -C evil --transform 's,^x,../../../../../../../../tmp/kern-add-escaped,' -cf c/escape x
build() { "$K" build -t "$T-$w:1" -f F c >log 2>&1; }
in_() { "$K" run --rm --pull never "$T-$w:1" sh -c "$1" 2>&1; }
is() { got=$(in_ "$2" | tr '\n' ' '); [ "$got" = "$3 " ] && echo "ok   $w: $1" || { echo "FAIL $w: $1: \"$got\", not \"$3\""; bad=1; }; }
for w in l f; do
  [ $w = f ] && export KERN_BUILD_FLAT=1
  { echo "FROM $I"; echo 'RUN adduser -D -u 1234 u && chmod 750 /home/u && mkdir -p /usr/realbin && ln -s usr/realbin /lbin && chmod 1777 /tmp'
    for z in $comp; do echo "ADD a.tar.$z /$z"; done; echo 'ADD plain no-name-says-it /new/dir/'; echo 'WORKDIR /w'; echo 'ADD a.tar.gz .'
    echo 'COPY a.tar.gz /copied/'; echo 'ADD --unpack=false a.tar.gz /closed/'; echo 'ADD text.gz empty /plain/'; echo 'ADD --chown=1234:1234 a.tar.gz /owned'
    echo 'ADD nodirs /'; echo 'ADD thelink /'; } >F
  build || { echo "FAIL $w: the build: $(tail -3 log)"; bad=1; continue; }
  grep -q 'ADD a.tar.gz /gz' log && echo "ok   $w: the build says ADD" || { echo "FAIL $w: the build does not say ADD: $(grep -m1 a.tar.gz log)"; bad=1; }
  for z in $comp; do is "$z" "cat /$z/deep/er/one /$z/two; readlink /$z/link; /$z/run" "one two two ran"; done
  is "two at once, one with a name that does not say it" "cat /new/dir/two" two
  is "in the working directory" "cat /w/two" two
  is "owner, mode and hard link are the archive's" "stat -c '%u:%g %a %h' /gz/two" "1000:1000 640 2"
  is "--chown" "stat -c %u:%g /owned/two /owned/deep" "1234:1234 1234:1234"
  is "COPY does not open it, nor --unpack=false" "ls /copied; ls /closed" "a.tar.gz a.tar.gz"
  is "what is not an archive is copied" "ls /plain" "empty text.gz"
  is "a directory of the image keeps its owner and mode" "stat -c '%n %u %a' /home/u /etc /tmp; cat /home/u/mine /etc/tarred" "/home/u 1234 750 /etc 0 755 /tmp 0 1777 mine tarred"
  # Built again it is not made again; with other bytes it is.
  build && { [ $w = f ] || grep -q 'ADD a.tar.gz /gz (cached)' log; } && echo "ok   $w: built again, it is there already" || { echo "FAIL $w: built again: $(tail -2 log)"; bad=1; }
  # A link of the image to a directory is gone through: what is behind it is not hidden by a directory of the archive.
  { echo "FROM $I"; echo 'RUN mkdir -p /usr/real && mv /bin /usr/real/bin && /usr/real/bin/busybox ln -s usr/real/bin /bin'; echo 'ADD thelink /'; } >F
  w=${w}k; build && is "through a link of the image" "readlink /bin; cat /usr/real/bin/tool; [ -x /bin/sh ] && echo sh" "usr/real/bin tool sh" || { echo "FAIL $w: the link: $(tail -2 log)"; bad=1; }; w=${w%k}
  for b in cut escape; do { echo "FROM $I"; echo "ADD $b /x/"; } >F
    if build; then echo "FAIL $w: $b: built"; bad=1; elif grep -q "ADD '$b'" log; then echo "ok   $w: $b is refused, by name"; else echo "FAIL $w: $b: $(tail -2 log)"; bad=1; fi; done
  [ -e /tmp/kern-add-escaped ] && { echo "FAIL $w: a file outside"; rm /tmp/kern-add-escaped; bad=1; }
done
exit $bad
