#!/usr/bin/env bash
# A container's image is replaced while it runs, by build, load, tag and commit: the container keeps every file, starts
# again on them, the name gives the new image, and once nobody needs the old one `kern gc` takes it.
# Each way has a cache of its own under one folder; the containers are named by this process.
# KERN=kern [IMAGE=busybox:1.36] bash tests/field/a-running-container-keeps-its-files.sh     (exit 1 = one lost its files)
set -uo pipefail
K=${KERN:-kern} I=${IMAGE:-busybox:1.36}
d=$(mktemp -d "$HOME/kern-keeps-XXXXXX")
trap 'for w in build load tag commit; do "$K" rm -f "keeps$$$w" "keeps$$$w-x" >/dev/null 2>&1; done; clean' EXIT
clean() { for w in build load tag commit; do XDG_CACHE_HOME="$d/$w" "$K" gc --images >/dev/null 2>&1; done; rm -rf "${d:?}"; }
"$K" save "$I" -o "$d/base.tar" || exit 1
one() {
    local w=$1 n="keeps$$$1" c="$d/$1-ctx" b a
    export XDG_CACHE_HOME="$d/$w"
    mkdir -p "$c" "$XDG_CACHE_HOME"
    is() { [ "$2" = "$3" ] && echo "ok    $w: $1" || echo "FAIL  $w: $1: '${2:0:150}', not '$3'"; }
    files() { "$K" exec "$1" sh -c 'ls -R /bin /data | wc -l; cat /v /data/f; stat -c %u:%g:%a /data' 2>&1 | tr '\n' ' '; }
    "$K" load -i "$d/base.tar" >/dev/null
    printf 'FROM %s AS a\nRUN mkdir /data && echo one >/data/f && chown -R 5:6 /data && chmod 700 /data\nFROM a\nRUN echo v1 >/v\n' "$I" >"$c/Dockerfile"
    "$K" build -t keeps:1 "$c" >"$c.log" 2>&1 || { echo "FAIL  $w: build"; tail -3 "$c.log"; return; }
    "$K" save keeps:1 -o "$c.tar" && "$K" rmi keeps:1 >/dev/null && "$K" load -i "$c.tar" >/dev/null
    "$K" run -d --name "$n" keeps:1 sleep 100 >/dev/null || { echo "FAIL  $w: run"; return; }
    b=$(files "$n")
    is "the container has files" "$((${b%% *} > 100))" 1
    case $w in
    build) sed -i 's/v1/v2/;s/one/two/' "$c/Dockerfile"; "$K" build -t keeps:1 "$c" ;;
    load) "$K" load -i "$c.tar" && "$K" load -i "$c.tar" ;;
    tag) "$K" tag "$I" keeps:1 ;;
    commit) "$K" run -d --name "$n-x" "$I" sh -c 'echo x >/v; sleep 50' && sleep 0.3 && "$K" commit "$n-x" keeps:1 && "$K" rm -f "$n-x" ;;
    esac >"$c.log" 2>&1
    is "the command itself" "$? $(grep -m1 '^error' "$c.log")" "0 "
    is "running, all its files" "$(files "$n")" "$b"
    "$K" gc >/dev/null 2>&1
    is "running, after kern gc" "$(files "$n")" "$b"
    case $w in build) a=v2 ;; load) a=v1 ;; tag) a=none ;; commit) a=x ;; esac
    is "the name gives the new image" "$("$K" run --rm --pull never keeps:1 sh -c 'cat /v 2>/dev/null || echo none' 2>&1 | tail -1)" "$a"
    "$K" stop --timeout 1 "$n" >/dev/null 2>&1
    "$K" start "$n" >/dev/null 2>"$c.log" || cat "$c.log"
    is "started again, all its files" "$(files "$n")" "$b"
    "$K" rm -f "$n" >/dev/null 2>&1
    "$K" gc >/dev/null 2>&1
    is "then nothing of the old one stays" "$(ls "$XDG_CACHE_HOME/kern/images" | grep -c 'old-\|\.load-')" 0
}
for w in build load tag commit; do one "$w" >"$d/$w.out" 2>&1 & done
wait
cat "$d"/*.out
! grep -q '^FAIL' "$d"/*.out
