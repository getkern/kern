#!/bin/sh
# kern-browser's entry point: Chromium with its own sandbox on, its DevTools protocol on port 9222,
# and with KERN_BROWSER_DESKTOP=1 a virtual display shown on port 6080 (noVNC).
#
#   KERN_BROWSER_DESKTOP=1           a visible browser on a virtual display, served on 6080
#   KERN_BROWSER_SIZE=1280x800       the display's size (desktop) and the window's (both modes)
#   KERN_BROWSER_VNC_PASSWORD=...    the desktop's password; a random one is made when unset
#   KERN_BROWSER_ALLOW_ORIGINS=...   origins allowed to open the DevTools WebSocket (comma-separated,
#                                    exact): `kern browser` passes http://127.0.0.1:PORT and
#                                    http://localhost:PORT for the port it publishes
#   arguments                        passed to Chromium after kern-browser's own (a URL, flags)
#
# WHY ORIGINS AND NOT `*`. Chromium refuses a DevTools WebSocket whose Origin header it was not
# told about (MEASURED: python's websocket-client, which sends one, got 403; Playwright and Puppeteer
# send none). `*` would let any web page try; the published port's own origin is all a client needs.
#
# WHY A RELAY FOR CDP. MEASURED with Chromium 156: `--remote-debugging-address` is ignored and the
# port listens on 127.0.0.1 only, which a port published from the box does not reach. Chromium
# listens on 127.0.0.1:9223 and `socat` relays the box's 9222 to it.
set -eu

SIZE="${KERN_BROWSER_SIZE:-1280x800}"
case "$SIZE" in
    *[!0-9x]*|x*|*x|*x*x*|"") echo "kern-browser: KERN_BROWSER_SIZE=$SIZE is not WIDTHxHEIGHT" >&2; exit 64 ;;
esac
W="${SIZE%x*}"
H="${SIZE#*x}"
PROFILE="${KERN_BROWSER_PROFILE:-/tmp/kern-browser-profile}"
mkdir -p "$PROFILE"

# CHROMIUM'S SANDBOX NEEDS A USER NAMESPACE, checked here so the answer is a sentence rather than
# Chromium's own advice to pass `--no-sandbox`, which this image never does.
if ! unshare -U -r true 2>/dev/null; then
    cat >&2 <<'MSG'
kern-browser: this box may not make a user namespace, which Chromium's own sandbox needs.
  Run it with `kern browser NAME`, or add `--security-opt nested-userns` to `kern run`.
  On Ubuntu 23.10 and later the kern binary also needs its AppArmor profile, as root too:
  kern doctor --apparmor-profile | sudo tee /etc/apparmor.d/kern >/dev/null && sudo apparmor_parser -r /etc/apparmor.d/kern
MSG
    exit 70
fi

# OUT OF MEMORY, SAID BY NAME. MEASURED: under `--memory 48m` the kernel killed Chromium's processes
# one by one (a box's OOM takes the process it picks, as Docker's does), Chromium exited, and the
# only words left were Chromium's own last log line. The box's cgroup counts each kill.
oom_note() {
    n=$(sed -n 's/^oom_kill //p' /sys/fs/cgroup/memory.events 2>/dev/null)
    if [ -n "$n" ] && [ "$n" -gt 0 ]; then
        echo "kern-browser: out of memory: the kernel killed $n of Chromium's processes; give the box more (kern browser --memory 2g)" >&2
    fi
}

PIDS=""
stop() {
    for p in $PIDS; do kill "$p" 2>/dev/null || true; done
}
trap 'stop; exit 143' TERM INT
trap 'stop' EXIT

# The DevTools relay: the box's 9222 to Chromium's loopback 9223.
socat TCP-LISTEN:9222,bind=0.0.0.0,fork,reuseaddr TCP:127.0.0.1:9223 &
PIDS="$PIDS $!"

set -- \
    --no-first-run \
    --no-default-browser-check \
    --user-data-dir="$PROFILE" \
    --remote-debugging-port=9223 \
    --disable-dev-shm-usage \
    --disable-background-networking \
    --disable-component-update \
    --disable-sync \
    --password-store=basic \
    --window-size="$W,$H" \
    ${KERN_BROWSER_ALLOW_ORIGINS:+"--remote-allow-origins=$KERN_BROWSER_ALLOW_ORIGINS"} \
    "$@"

if [ "${KERN_BROWSER_DESKTOP:-0}" = 1 ]; then
    export DISPLAY=:99
    Xvfb :99 -screen 0 "${W}x${H}x24" -nolisten tcp >/dev/null 2>&1 &
    PIDS="$PIDS $!"
    i=0
    while [ ! -S /tmp/.X11-unix/X99 ] && [ "$i" -lt 100 ]; do i=$((i + 1)); sleep 0.05; done
    [ -S /tmp/.X11-unix/X99 ] || { echo "kern-browser: the virtual display did not start" >&2; exit 71; }
    PW="${KERN_BROWSER_VNC_PASSWORD:-}"
    if [ -z "$PW" ]; then
        PW=$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')
    fi
    x11vnc -storepasswd "$PW" "$PROFILE/.vncpass" >/dev/null 2>&1
    # x11vnc on the box's loopback only: the web page (websockify) is the one way in.
    x11vnc -display :99 -localhost -rfbport 5900 -rfbauth "$PROFILE/.vncpass" -forever -shared \
        -quiet -nopw -noxdamage >/dev/null 2>&1 &
    PIDS="$PIDS $!"
    websockify --web /usr/share/novnc 0.0.0.0:6080 127.0.0.1:5900 >/dev/null 2>&1 &
    PIDS="$PIDS $!"
    echo "kern-browser: desktop on port 6080, password $PW"
    chromium --window-position=0,0 --start-maximized "$@" 2>"$PROFILE/chromium.log" &
else
    chromium --headless "$@" 2>"$PROFILE/chromium.log" &
fi
BROWSER=$!
PIDS="$PIDS $BROWSER"

# READY WHEN CDP ANSWERS, said once on stdout so a caller can wait for the line.
i=0
until python3 -c 'import urllib.request as u; u.urlopen("http://127.0.0.1:9223/json/version", timeout=1)' 2>/dev/null; do
    if ! kill -0 "$BROWSER" 2>/dev/null; then
        echo "kern-browser: Chromium exited before its DevTools port opened; its log:" >&2
        tail -n 20 "$PROFILE/chromium.log" >&2 || true
        oom_note
        exit 72
    fi
    i=$((i + 1))
    [ "$i" -lt 600 ] || { echo "kern-browser: DevTools did not answer in 30 s" >&2; exit 73; }
    sleep 0.05
done
echo "kern-browser: ready, DevTools on port 9222"

set +e
wait "$BROWSER"
code=$?
set -e
oom_note
exit "$code"
