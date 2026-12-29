#!/usr/bin/env bash
# What `kern save` writes is what the image holds: the owner of a link, a file with several names once, the time of a
# directory of another stage.
# KERN=kern [IMAGE=busybox:1.36] bash tests/field/save-keeps-owners-and-links.sh     (exit 1 = one was lost)
set -uo pipefail
K=${KERN:-kern} I=${IMAGE:-busybox:1.36} n=keeps$$ bad=0
d=$(mktemp -d "$HOME/kern-save-XXXXXX")
trap '"$K" rmi "$n:1" "$n:2" >/dev/null 2>&1; rm -rf "${d:?}"' EXIT
is() { [ "$2" = "$3" ] && echo "ok    $1" || { echo "FAIL  $1: '$2', not '$3'"; bad=1; }; }
mkdir "$d/ctx" "$d/x"
cat >"$d/ctx/Dockerfile" <<EOF
FROM $I AS s
RUN mkdir -p /s/d && head -c 2000000 /dev/urandom >/s/one && ln /s/one /s/d/two && ln -s one /s/l && touch -d '2020-01-02 03:04:05' /s/d
FROM $I
COPY --from=s --chown=7:8 /s /l
RUN ln -s q /mine && chown -h 9:9 /mine
EOF
"$K" build --no-cache -t "$n:1" "$d/ctx" >"$d/log" 2>&1 || { tail -5 "$d/log"; echo "FAIL  build"; exit 1; }
seen() { "$K" run --rm --pull never "$1" sh -c 'stat -c "%n %u:%g" /l/l /mine /l/one; stat -c "%h" /l/one /l/d/two' | tr '\n' ' '; }
want='/l/l 7:8 /mine 9:9 /l/one 7:8 2 2 '
is "the image" "$(seen "$n:1")" "$want"
is "the time of a directory COPY --from took" "$("$K" run --rm --pull never "$n:1" stat -c %y /l/d | cut -c1-19)" "2020-01-02 03:04:05"
"$K" save "$n:1" -o "$d/1.tar" || bad=1
"$K" rmi "$n:1" >/dev/null && "$K" load -i "$d/1.tar" >/dev/null || bad=1
is "saved and loaded" "$(seen "$n:1")" "$want"
"$K" save "$I" -o "$d/base.tar"
grown=$(($(stat -c %s "$d/1.tar") - $(stat -c %s "$d/base.tar")))
is "the archive holds each file once" "$((grown < 3500000))" 1
exit $bad
