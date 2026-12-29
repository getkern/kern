#!/usr/bin/env bash
# A file a container makes is 644 and a directory 755, whatever the umask of who started it: run, exec, --user, a detached
# container, a build's RUN, a folder of the computer, compose.
# KERN=kern [IMAGE=busybox:1.36] bash tests/field/umask-is-the-containers.sh     (exit 1 = one had the caller's)
set -uo pipefail
K=${KERN:-kern} I=${IMAGE:-busybox:1.36} n=umask$$ bad=0
d=$(mktemp -d "$HOME/kern-umask-XXXXXX")
trap '"$K" stop "$n" >/dev/null 2>&1; "$K" rm "$n" >/dev/null 2>&1; (cd "$d/c" 2>/dev/null && "$K" compose down >/dev/null 2>&1); "$K" rmi "$n:1" >/dev/null 2>&1; rm -rf "${d:?}"' EXIT
make='umask; cd "$0" && touch f && mkdir d && stat -c %a f d; rm -r f d'
want='0022 644 755'
is() { got=$(tr '\n' ' ' <<<"$2"); [ "${got% }" = "$want" ] && echo "ok    $1" || { echo "FAIL  $1: ${got% }, not $want"; bad=1; }; }
mkdir "$d/v" "$d/c" "$d/c/v"; chmod 777 "$d/v"
for u in 002 077 000; do
    umask $u
    is "run, umask $u" "$("$K" run --rm "$I" sh -c "$make" /tmp)"
    is "run --user, umask $u" "$("$K" run --rm --user 1000:1000 "$I" sh -c "$make" /tmp)"
    is "run -v, umask $u" "$("$K" run --rm -v "$d/v:/v" "$I" sh -c "$make" /v)"
    "$K" run -d --name "$n" "$I" sleep 60 >/dev/null
    is "exec, umask $u" "$("$K" exec "$n" sh -c "$make" /tmp)"
    is "exec --user, umask $u" "$("$K" exec --user 1000 "$n" sh -c "$make" /tmp)"
    "$K" stop --timeout 1 "$n" >/dev/null 2>&1; "$K" rm "$n" >/dev/null 2>&1
    printf 'FROM %s\nRUN touch /f && mkdir /d\n' "$I" >"$d/Dockerfile"
    "$K" build --no-cache -t "$n:1" "$d" >/dev/null 2>&1
    is "build, umask $u" "0022 $("$K" run --rm --pull never "$n:1" stat -c %a /f /d)"
done
printf 'services:\n  a:\n    image: %s\n    command: ["sh", "-c", "umask >/v/out; touch /v/f; mkdir /v/d; stat -c %%a /v/f /v/d >>/v/out"]\n    volumes: ["./v:/v"]\n' "$I" >"$d/c/compose.yaml"
umask 002
(cd "$d/c" && timeout 60 "$K" compose up >/dev/null 2>&1)
is "compose" "$(cat "$d/c/v/out")"
exit $bad
