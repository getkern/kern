#!/bin/sh
# A tag built again without layers (KERN_BUILD_FLAT=1, or a system with none for a normal user) is the new image, whole, also
# when the old one has a private directory of another user; layered over flat and flat over layered too; nothing stays behind.
# KERN=kern sh tests/field/build-flat-again.sh     (exit 1 = a build failed, or the tag is not what was built)
[ -n "${BASH_VERSION:-}" ] || exec bash --posix "$0" "$@"; set -o pipefail
K=${KERN:-kern}; I=${IMAGE:-busybox:1.36}; bad=0; D=$(mktemp -d "$HOME/kern-again.XXXXXX") || exit 1; T=again$$
"$K" pull "$I" >/dev/null 2>&1; "$K" save "$I" -o "$D/image.tar" >/dev/null 2>&1; mkdir "$D/cache" "$D/c"; export XDG_CACHE_HOME="$D/cache"
cleanup() { "$K" rmi "$T:1" "$T:none" "$I" >/dev/null 2>&1; unshare --user --map-auto --map-root-user -- rm -rf -- "${D:?}" 2>/dev/null || rm -rf -- "${D:?}"; }; trap cleanup EXIT
cd "$D" || exit 1; "$K" load -i image.tar >/dev/null 2>&1 || { echo "SKIP: no $I here"; exit 77; }
n=0
for way in flat flat layered flat layered layered flat; do
  n=$((n + 1)); f=''; [ $way = flat ] && f=1
  printf 'FROM %s\nRUN mkdir /x && echo %s >/x/f && chown -R 1000:1000 /x && chmod 700 /x && echo %s >/n\n' "$I" $n $n >F
  env ${f:+KERN_BUILD_FLAT=1} "$K" build -t "$T:1" -f F c >log 2>&1 || { echo "FAIL build $n, $way: $(tail -1 log)"; bad=1; }
  got=$("$K" run --rm --pull never "$T:1" sh -c 'cat /n /x/f; stat -c %u:%a /x; ls /bin/sh' 2>&1 | tr '\n' ' ')
  [ "$got" = "$n $n 1000:700 /bin/sh " ] && echo "ok   build $n, $way" || { echo "FAIL build $n, $way: the tag is \"$got\""; bad=1; }
done
left=$(find cache/kern -maxdepth 2 \( -name '*.old-*' -o -name '.materialize-*' \) 2>/dev/null | wc -l)
[ "$left" = 0 ] && echo "ok   nothing of the old ones stays" || { echo "FAIL $left old ones stay"; bad=1; }
exit $bad
