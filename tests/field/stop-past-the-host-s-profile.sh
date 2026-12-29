#!/bin/bash
# A program of a light box can be under an AppArmor profile of THIS computer, attached by its path (mysql-server's
# usr.sbin.mysqld is one), and such a profile refuses the signals of a kern that has a label of its own. The box is
# stopped, killed and signalled all the same, in order, and nothing of it is left running.
# Usage: KERN=/path/kern stop-past-the-host-s-profile.sh   (exit 0 = all hold, 77 = no such profile here)
set -u -o pipefail
K="${KERN:?}"; I="${IMAGE:-busybox:1.36}"; bad=0; P=/usr/sbin/mysqld
. "$(cd "$(dirname "$0")" && pwd)/lib-own-state.sh"
trap '"$K" rm -f $(cat "$OWN_STATE/names" 2>/dev/null) >/dev/null 2>&1; own_state_gone' EXIT
command -v cc >/dev/null || { echo "SKIP: no cc here"; exit 77; }
label() { tr -d '\0\n' <"/proc/$1/attr/current" 2>/dev/null; }
# A label with no confinement and a name of its own, as an editor's terminal has: the one this shell has, or one of those Ubuntu ships.
for l in vscode chrome firefox crun; do
    [ "$(label self)" = unconfined ] || break
    printf 'changeprofile %s' "$l" 2>/dev/null >/proc/self/attr/current
done
case "$(label self)" in *"(unconfined)") ;; *) echo "SKIP: this shell is '$(label self)', and no other label can be taken"; exit 77 ;; esac
"$K" pull "$I" >/dev/null 2>&1 || { echo "FAIL: pull $I"; exit 1; }
cat >"$OWN_STATE/p.c" <<'C'
#include <signal.h>
#include <unistd.h>
static void term(int s) { (void)s; _exit(7); }
int main(int n, char **v) { (void)v; signal(SIGTERM, n > 1 ? SIG_IGN : term); signal(SIGUSR1, term); for (;;) pause(); }
C
cc -static -o "$OWN_STATE/prog" "$OWN_STATE/p.c" || { echo "SKIP: cc cannot link statically"; exit 77; }
now() { date +%s%3N; }
case_() { # NAME EXIT ARGS OF KERN, the box's name last
    n="hp$$-$1"; want="$2"; shift 2; echo "$n" >>"$OWN_STATE/names"
    "$K" run -d --name "$n" -v "$OWN_STATE/prog:$P:ro" "$I" "$P" >/dev/null || { echo "FAIL $n did not start"; bad=1; return; }
    i=0; pid=; until [ -n "$pid" ] || [ $i -ge 50 ]; do i=$((i + 1)); sleep 0.1
        for q in $(pgrep -x mysqld); do grep -q "$n" "/proc/$q/cgroup" 2>/dev/null && pid=$q; done; done
    [ -n "$pid" ] || { echo "FAIL $n: its program is not running"; bad=1; return; }
    case "$(label "$pid")" in "$P (enforce)") ;; *) echo "SKIP: no profile of this computer took $P ('$(label "$pid")')"; exit 77 ;; esac
    t=$(now); said="$("$K" "$@" "$n" 2>&1)"; rc=$?; t=$(($(now) - t))
    i=0; while [ -d "/proc/$pid" ] && [ $i -lt 20 ]; do i=$((i + 1)); sleep 0.1; done
    left=no; [ -d "/proc/$pid" ] && left=yes
    got="$("$K" inspect -f '{{.State.ExitCode}}' "$n" 2>/dev/null)"
    if [ $rc = 0 ] && [ $left = no ] && [ "$got" = "$want" ] && [ $t -lt 5000 ]; then echo "ok   kern $*: exit $got, $t ms"
    else echo "FAIL kern $*: rc $rc, exit '$got' for $want, $t ms, still running: $left: $said"; bad=1; fi
}
case_ stop 7 stop
case_ kill 137 kill
case_ usr1 7 kill -s USR1
case_ now 137 stop -t 0
# In the foreground: what is told to kern itself.
n="hp$$-fg"; echo "$n" >>"$OWN_STATE/names"
"$K" run --name "$n" -v "$OWN_STATE/prog:$P:ro" "$I" "$P" & front=$!
i=0; until pgrep -x mysqld | while read -r q; do grep -q "$n" "/proc/$q/cgroup" 2>/dev/null && echo up; done | grep -q up || [ $i -ge 50 ]; do i=$((i + 1)); sleep 0.1; done
kill -TERM $front; (sleep 5; kill -KILL $front 2>/dev/null) & late=$!
wait $front; rc=$?; kill $late 2>/dev/null
if [ $rc = 7 ]; then echo "ok   TERM to a kern in the foreground: exit 7"; else echo "FAIL TERM to a kern in the foreground: exit $rc for 7"; bad=1; fi
# In the foreground, past its time, and deaf to SIGTERM: SIGKILL 2 s later, or its cgroup, and exit 137. The outer
# `timeout` answers 137 too, after 20 s: the time tells them apart.
n="hp$$-late"; echo "$n" >>"$OWN_STATE/names"; t=$(now)
timeout -s KILL 20 "$K" run --timeout 1 --name "$n" -v "$OWN_STATE/prog:$P:ro" "$I" "$P" deaf >/dev/null 2>&1; rc=$?; t=$(($(now) - t))
left=no; for q in $(pgrep -x mysqld); do grep -q "$n" "/proc/$q/cgroup" 2>/dev/null && left=yes; done
if [ $rc = 137 ] && [ $left = no ] && [ $t -lt 15000 ]; then echo "ok   --timeout 1 of a deaf one: exit $rc, $t ms"
else echo "FAIL --timeout 1 of a deaf one: exit $rc, $t ms, still running: $left"; bad=1; fi
[ $bad = 0 ] && echo "ok: stopped past the computer's own profile"
exit $bad
