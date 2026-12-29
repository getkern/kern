#!/usr/bin/env bash
# A service is made anew after each new image of its tag, by load, tag, commit and a build without layers, and stays up:
# `kern gc` takes every replaced copy, the service keeps its files, and one that began BEFORE the last change keeps its own.
# Each way has a cache of its own under one folder; the containers are named by this process.
# KERN=kern [IMAGE=busybox:1.36] bash tests/field/gc-frees-old-copies-beside-a-service.sh     (exit 1 = a copy stayed, or files went)
set -uo pipefail
K=${KERN:-kern} I=${IMAGE:-busybox:1.36}
d=$(mktemp -d "$HOME/kern-copies-XXXXXX")
trap 'for w in load tag commit build; do "$K" rm -f "cop$$$w" "cop$$$w-x" >/dev/null 2>&1; done; clean' EXIT
clean() { unshare --user --map-auto --map-root-user -- rm -rf -- "${d:?}" 2>/dev/null || rm -rf -- "${d:?}"; }
"$K" save "$I" -o "$d/base.tar" || exit 1
one() {
    local w=$1 n="cop$$$1" t="copies-$1:1" c="$d/$1-ctx" i b
    export XDG_CACHE_HOME="$d/$w"
    mkdir -p "$c" "$XDG_CACHE_HOME"
    is() { [ "$2" = "$3" ] && echo "ok    $w: $1" || echo "FAIL  $w: $1: '${2:0:150}', not '$3'"; }
    copies() { ls "$XDG_CACHE_HOME/kern/images" | grep -c '\.old-'; }
    files() { "$K" exec "$n" sh -c 'ls -R /bin /etc | wc -l' 2>&1; }
    "$K" load -i "$d/base.tar" >/dev/null
    "$K" run -d --name "$n-x" "$I" sleep 200 >/dev/null
    renew() {
        case $w in
        load) "$K" load -i "$c.tar" ;;
        tag) "$K" tag "$I" $t ;;
        commit) "$K" exec "$n-x" sh -c "echo $1 >/v" && "$K" commit "$n-x" $t ;;
        build) printf 'FROM %s\nRUN echo %s >/v\n' "$I" "$1" >"$c/Dockerfile" && KERN_BUILD_FLAT=1 "$K" build --no-cache -t $t "$c" ;;
        esac >"$c.log" 2>&1 || { echo "FAIL  $w: renew $1"; tail -3 "$c.log"; }
    }
    [ $w = load ] && "$K" commit "$n-x" $t >/dev/null && "$K" save $t -o "$c.tar"
    renew 0
    "$K" run -d --name "$n" $t sleep 200 >/dev/null || { echo "FAIL  $w: run"; return; }
    b=$(files)
    for i in 1 2 3; do
        renew $i
        "$K" rm -f "$n" >/dev/null 2>&1
        "$K" run -d --name "$n" $t sleep 200 >/dev/null || echo "FAIL  $w: run $i"
    done
    "$K" gc >/dev/null 2>&1
    is "no replaced copy stays beside the running service" "$(copies)" 0
    is "the service has all its files" "$(files)" "$b"
    renew 4
    "$K" gc >/dev/null 2>&1
    is "one that began before the change has all its files" "$(files)" "$b"
    "$K" rm -f "$n" "$n-x" >/dev/null 2>&1
    "$K" gc >/dev/null 2>&1
    is "with nobody, nothing stays" "$(copies)" 0
}
# Beside starts of another image all the time: a look of `gc` always finds one that is new.
XDG_CACHE_HOME="$d/busy" "$K" load -i "$d/base.tar" >/dev/null
(while [ ! -e "$d/done" ]; do XDG_CACHE_HOME="$d/busy" "$K" run --rm "$I" true; done >/dev/null 2>&1) &
busy=$!
ways=()
for w in load tag commit build; do one "$w" >"$d/$w.out" 2>&1 & ways+=($!); done
wait "${ways[@]}"
: >"$d/done"
wait "$busy"
cat "$d"/*.out
! grep -q '^FAIL' "$d"/*.out
