# Read by a test that sweeps (`stop --all`, `prune`, `gc`): kern's state in directories of the test's
# own, so that it sees its own boxes and nobody else's. The user's systemd units are of that state too
# (`stop --all` stops the ones kern wrote). The images stay the user's: a sweep of those needs an
# XDG_CACHE_HOME of its own. `own_state_gone` at the end; `scripts/tests-own-state.py` checks its use.
OWN_STATE=$(mktemp -d "${XDG_RUNTIME_DIR:-/tmp}/kstate.XXXXXX") || exit 1
export XDG_RUNTIME_DIR="$OWN_STATE/run" XDG_CONFIG_HOME="$OWN_STATE/conf" XDG_DATA_HOME="$OWN_STATE/data"
mkdir -m 700 "$XDG_RUNTIME_DIR" "$XDG_CONFIG_HOME" "$XDG_DATA_HOME" || exit 1
own_state_gone() {
    # A volume's files belong to its boxes' users, and only kern takes those away.
    for v in "$OWN_STATE"/data/kern/volumes/*/; do
        [ -d "$v" ] && [ -n "${KERN:-}" ] && "$KERN" volume rm "$(basename "$v")" >/dev/null 2>&1
    done
    case "$OWN_STATE" in */kstate.??????) rm -rf "$OWN_STATE" ;; esac
}
# Who listens on TCP port $1 of this computer, a line each; nothing when nobody does (`lsof` then ends with 1),
# and a line that says so when it cannot be asked.
listeners() {
    if [ "$(uname)" != Darwin ]; then ss -ltnH "sport = :$1" || echo "ss failed: $?"
    elif command -v lsof >/dev/null; then { lsof -nP -iTCP:"$1" -sTCP:LISTEN || :; } | sed 1d
    else echo "no lsof here"; fi
}
# Now, in milliseconds: macOS's `date` has none.
now_ms() { python3 -c 'import time; print(time.time_ns() // 1000000)'; }
