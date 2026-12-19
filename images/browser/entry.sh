#!/bin/sh
# kern-browser's entry point: Chromium with its own sandbox on, its DevTools protocol on port 9222,
# and with KERN_BROWSER_DESKTOP=1 a virtual display shown on port 6080 (noVNC).
#
#   KERN_BROWSER_DESKTOP=1           a visible browser on a virtual display, served on 6080
#   KERN_BROWSER_SIZE=1280x800       the display's size (desktop) and the window's (both modes)
#   KERN_BROWSER_VNC_PASSWORD=...    the desktop's password; a random one is made when unset
#   KERN_BROWSER_VNC_VIEW_PASSWORD=. the desktop's view-only password (it watches, it cannot type or
#                                    click); a random one is made when unset
#   KERN_BROWSER_DESKTOP_TTL=SECONDS the desktop's links stop working after this long: new connections
#                                    are refused and open ones are closed (the browser keeps running)
#   KERN_BROWSER_PROFILE=DIR         the profile (cookies, logins); `kern browser --profile` mounts a
#                                    volume at /profile and names it, else it is /tmp's, gone with the box
#   KERN_BROWSER_PROFILE_FROM=DIR    a profile to start FROM, read-only: copied into /tmp and used there,
#                                    so nothing of this run is written back (`--profile-readonly`); with
#                                    KERN_BROWSER_COPY_ONLY=1 copied into KERN_BROWSER_PROFILE and no
#                                    browser started (`kern browser profile copy`)
#   KERN_BROWSER_CA=BASE64           PEM certificates (base64 of them) Chromium trusts besides its own:
#                                    `kern browser --ca FILE`, for a company network's authority
#   KERN_BROWSER_ALLOW_ORIGINS=...   origins allowed to open the DevTools WebSocket (comma-separated,
#                                    exact): `kern browser` passes http://127.0.0.1:PORT,
#                                    http://localhost:PORT and, with IPv6, http://[::1]:PORT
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
# At least 1x1, as `kern browser --size` checks: MEASURED, 0x0 started a browser with no window.
[ "$W" -gt 0 ] && [ "$H" -gt 0 ] || { echo "kern-browser: KERN_BROWSER_SIZE=$SIZE is not WIDTHxHEIGHT" >&2; exit 64; }
PROFILE="${KERN_BROWSER_PROFILE:-/tmp/kern-browser-profile}"
mkdir -p "$PROFILE"
# WHAT IS NOT THE PROFILE STAYS OUT OF IT: Chromium's log and the desktop's password file, so a
# profile kept in a volume carries cookies and logins and nothing of a run.
RUN=/tmp/kern-browser-run
mkdir -p "$RUN"; chmod 700 "$RUN"

# A PROFILE READ, NOT WRITTEN: copied from the read-only mount into this box's /tmp and used there.
# Several browsers can start from one profile this way, each with its own copy, while one browser at
# most writes it. Caches are left out (they are rebuilt), and so is a running browser's lock.
if [ -n "${KERN_BROWSER_PROFILE_FROM:-}" ]; then
    # THE DIRECTORY'S CHILDREN, NOT THE DIRECTORY: an archive of `.` carries the source's own mode,
    # which tar then sets on the directory copied into and may not (a volume's is root's; MEASURED:
    # "Cannot change mode to rwxrwxrwx", the copy failed).
    (cd "$KERN_BROWSER_PROFILE_FROM" && find . -mindepth 1 -maxdepth 1 -print0 \
        | tar --exclude='./Singleton*' --exclude='*/Cache' --exclude='*/Code Cache' \
              --exclude='*/GPUCache' --exclude='./GrShaderCache' --exclude='./ShaderCache' \
              --exclude='./component_crx_cache' --null -T - -cf -) 2>"$RUN/profile-copy.err" \
        | tar -C "$PROFILE" -xf - 2>>"$RUN/profile-copy.err" || true
    if [ -s "$RUN/profile-copy.err" ]; then
        echo "kern-browser: could not copy the profile to start from ($(head -n 1 "$RUN/profile-copy.err")); the copy lives in /tmp, 512 MiB" >&2
        exit 76
    fi
    # `kern browser profile copy`: the copy is all that was asked (into the volume at KERN_BROWSER_PROFILE).
    if [ "${KERN_BROWSER_COPY_ONLY:-0}" = 1 ]; then
        echo "kern-browser: profile copied"
        exit 0
    fi
    echo "kern-browser: started from a copy of the profile; nothing of this run is written back"
fi

# A KEPT PROFILE'S LOCK FROM A RUN THAT ENDED HARD. Chromium marks a profile in use with Singleton*
# links naming the host and pid; a box is a new host each time, so after a box was killed the next one
# reads "in use by another computer" and refuses. kern starts one browser per profile at a time
# (`kern browser --profile`), so a lock found here is a dead run's.
# A LOCK THIS USER CANNOT REMOVE is another user's: /profile is mode 1777, sticky as /tmp, so a box that
# wrote into the profile's volume as root left files the browser (uid 1000) may not delete. MEASURED:
# the start failed on rm's own "Operation not permitted" and nothing said why; this says it.
if ! rm -f "$PROFILE/SingletonLock" "$PROFILE/SingletonSocket" "$PROFILE/SingletonCookie" 2>/dev/null; then
    echo "kern-browser: the profile holds a lock file of another user (written into its volume by another box as root?), which the browser (uid $(id -u)) cannot remove: $(ls -ln "$PROFILE" 2>/dev/null | grep Singleton | tr -s ' ' | cut -d' ' -f3,9- | tr '\n' ';'). Remove those files from the volume, as the user that wrote them, or start with another --profile" >&2
    exit 69
fi

# A KEPT PROFILE KEEPS ITS SESSION, as Chrome's "Continue where you left off" does. MEASURED: a login
# made in a kept profile was gone in the next browser, and the profile's cookie database was empty:
# the site's login is a session cookie (no expiry), which Chromium writes only under that setting.
# Merged into the profile's own Preferences, so nothing else of it changes; python only when the
# setting is not there yet (Chromium writes the file compact, this merge with a space after the colon).
# A copy (KERN_BROWSER_PROFILE_FROM) carries the setting of the browser that wrote it.
if [ -n "${KERN_BROWSER_PROFILE:-}" ] && ! grep -qE '"restore_on_startup": ?1[,}]' "$PROFILE/Default/Preferences" 2>/dev/null; then
    python3 - "$PROFILE/Default/Preferences" <<'PY' || { echo "kern-browser: could not set the profile to keep its session" >&2; exit 68; }
import json, os, sys
path = sys.argv[1]
os.makedirs(os.path.dirname(path), exist_ok=True)
try:
    with open(path) as f:
        prefs = json.load(f)
except (OSError, ValueError):
    prefs = {}
prefs.setdefault("session", {})["restore_on_startup"] = 1
tmp = path + ".kern-tmp"
with open(tmp, "w") as f:
    json.dump(prefs, f)
os.replace(tmp, path)
PY
fi

# CERTIFICATE AUTHORITIES OF THE CALLER'S, into the NSS database Chromium reads on Linux
# ($HOME/.pki/nssdb; HOME is /tmp, so they are imported again each start and never saved with a
# profile). Certificates only: `kern browser --ca` refuses a file with a private key before it gets here.
# In parts: KERN_BROWSER_CA, then KERN_BROWSER_CA_1, _2... (one environment value is limited to 128 KiB,
# and a system's whole bundle is more as base64).
if [ -n "${KERN_BROWSER_CA:-}" ]; then
    {
        printf '%s' "$KERN_BROWSER_CA"
        i=1
        while eval "[ -n \"\${KERN_BROWSER_CA_$i:-}\" ]"; do
            eval "printf '%s' \"\$KERN_BROWSER_CA_$i\""
            i=$((i + 1))
        done
    } | base64 -d > "$RUN/ca.pem" 2>/dev/null || {
        echo "kern-browser: KERN_BROWSER_CA is not base64" >&2; exit 65; }
    db="$HOME/.pki/nssdb"
    mkdir -p "$db"
    [ -f "$db/cert9.db" ] || certutil -N -d "sql:$db" --empty-password
    n=0
    awk -v dir="$RUN" '/-----BEGIN CERTIFICATE-----/{n++; f=dir"/ca-"n".pem"} f{print > f} /-----END CERTIFICATE-----/{close(f); f=""}' "$RUN/ca.pem"
    for c in "$RUN"/ca-*.pem; do
        [ -f "$c" ] || continue
        n=$((n + 1))
        certutil -A -d "sql:$db" -t "C,," -n "kern-browser-ca-$n" -i "$c" || {
            echo "kern-browser: certutil refused certificate $n of KERN_BROWSER_CA" >&2; exit 66; }
    done
    [ "$n" -gt 0 ] || { echo "kern-browser: KERN_BROWSER_CA holds no certificate" >&2; exit 67; }
    echo "kern-browser: trusting $n certificate authorit$( [ "$n" = 1 ] && echo y || echo ies) of yours"
fi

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

# The helpers the browser needs, as PID:NAME: one that ends takes the box with it (see the end), and
# all are ended with the box, Chromium last.
PARTS=""
stop() {
    for part in $PARTS; do kill "${part%%:*}" 2>/dev/null || true; done
    [ -z "${BROWSER:-}" ] || kill "$BROWSER" 2>/dev/null || true
}
# CHROMIUM RUNS IN A SESSION OF ITS OWN (`setsid` below): `kern stop` signals the box's whole process
# group (so a shell's child wakes at once), and in that group Chromium took the SIGTERM itself and
# exited without writing its cookies, before this script could ask it to close (MEASURED: the
# profile read `exit_type: SessionEnded`, its cookie database empty).
#
# STOPPED, CHROMIUM IS LET FINISH FIRST: it writes its cookies to the profile when it exits in order
# (and only every so often before that). MEASURED: a login made in a kept profile was gone in the next
# browser when this script ended at once on SIGTERM and took Chromium down with it. `kern stop`'s
# grace is the time it gets; a kill (`kern rm -f`) still loses what was not written yet (Chromium writes
# cookies about every 30 s on its own).
graceful() {
    if [ -n "${BROWSER:-}" ] && kill -0 "$BROWSER" 2>/dev/null; then
        # Asked to close over DevTools first (cookies written); SIGTERM only if that cannot be sent.
        if python3 /usr/local/lib/kern-browser/close.py 9223 2>/dev/null; then
            echo "kern-browser: stopping: Chromium asked to close (cookies written)"
        else
            echo "kern-browser: stopping: DevTools did not take the close, Chromium sent SIGTERM"
            kill -TERM "$BROWSER" 2>/dev/null || true
        fi
        i=0
        while kill -0 "$BROWSER" 2>/dev/null && [ "$i" -lt 100 ]; do i=$((i + 1)); sleep 0.1; done
    fi
    stop
}
trap 'graceful; exit 143' TERM INT
trap 'stop' EXIT

# The DevTools relay: the box's 9222 to Chromium's loopback 9223.
# Its words go to a file of the run's, not the box's log: a client that connects before Chromium
# listens (`kern browser` asks until it answers) is a "Connection refused" line each time.
socat TCP-LISTEN:9222,bind=0.0.0.0,fork,reuseaddr TCP:127.0.0.1:9223 2>"$RUN/socat.log" &
PARTS="$PARTS $!:socat"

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
    PARTS="$PARTS $!:Xvfb"
    i=0
    while [ ! -S /tmp/.X11-unix/X99 ] && [ "$i" -lt 100 ]; do i=$((i + 1)); sleep 0.05; done
    [ -S /tmp/.X11-unix/X99 ] || { echo "kern-browser: the virtual display did not start" >&2; exit 71; }
    PW="${KERN_BROWSER_VNC_PASSWORD:-}"
    if [ -z "$PW" ]; then
        PW=$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')
    fi
    VPW="${KERN_BROWSER_VNC_VIEW_PASSWORD:-}"
    if [ -z "$VPW" ]; then
        VPW=$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')
    fi
    x11vnc -storepasswd "$PW" "$RUN/.vncpass" >/dev/null 2>&1
    x11vnc -storepasswd "$VPW" "$RUN/.vncviewpass" >/dev/null 2>&1
    # x11vnc on the box's loopback only: the web page (websockify) is the one way in. A second one,
    # VIEW-ONLY on the server's side (`-viewonly`: the keys and clicks of its clients are dropped
    # there, not in the page), behind a password of its own.
    x11vnc -display :99 -localhost -rfbport 5900 -rfbauth "$RUN/.vncpass" -forever -shared \
        -quiet -nopw -noxdamage >/dev/null 2>&1 &
    PARTS="$PARTS $!:x11vnc"
    x11vnc -display :99 -localhost -rfbport 5901 -rfbauth "$RUN/.vncviewpass" -forever -shared \
        -viewonly -quiet -nopw -noxdamage >/dev/null 2>&1 &
    PARTS="$PARTS $!:x11vnc-view"
    # THE VNC PASSWORD IS ONLY ITS FIRST 8 CHARACTERS: the protocol's DES key is 8 bytes. MEASURED: the
    # desktop opened with the password cut to 8 characters, and with 8 plus junk; 8 hex digits are 32
    # bits. So the page relays a WebSocket only for the WHOLE password as websockify's token, and a
    # connection without it ends there, before VNC; the VNC password stays behind it.
    # The file is read again at each connection (TokenFile), so emptying it ends the links (TTL).
    printf '%s: 127.0.0.1:5900\n%s: 127.0.0.1:5901\n' "$PW" "$VPW" > "$RUN/vnc-tokens"
    websockify --web /usr/share/novnc --token-plugin TokenFile --token-source "$RUN/vnc-tokens" \
        0.0.0.0:6080 >/dev/null 2>&1 &
    WEBSOCKIFY=$!
    PARTS="$PARTS $WEBSOCKIFY:websockify"
    echo "kern-browser: desktop on port 6080, password $PW, view-only password $VPW"
    case "${KERN_BROWSER_DESKTOP_TTL:-}" in
        "") ;;
        *[!0-9]*|0) echo "kern-browser: KERN_BROWSER_DESKTOP_TTL=$KERN_BROWSER_DESKTOP_TTL is not a number of seconds" >&2; exit 64 ;;
        *)
            read -r up _ < /proc/uptime
            DESKTOP_UNTIL=$(( ${up%.*} + KERN_BROWSER_DESKTOP_TTL ))
            echo "kern-browser: the desktop's links stop working in $KERN_BROWSER_DESKTOP_TTL s"
            ;;
    esac
    # WEBGL ON THE DESKTOP AS HEADLESS HAS IT: SwiftShader. On Xvfb Chromium otherwise picks Mesa's
    # software OpenGL (llvmpipe), which it blocklists for WebGL. MEASURED: chrome://gpu "WebGL:
    # Disabled", getContext("webgl") null; headless, SwiftShader, both WebGL versions drew.
    # COMPOSITED BY THE CPU: SwiftShader's emulated GPU composited a page full of ads with 10.2 cores,
    # the CPU with 1.03 (MEASURED 19/12, 1920x1152); WebGL still draws with SwiftShader.
    setsid chromium --window-position=0,0 --start-maximized --use-angle=swiftshader --disable-gpu-compositing "$@" 2>"$RUN/chromium.log" &
else
    setsid chromium --headless "$@" 2>"$RUN/chromium.log" &
fi
BROWSER=$!

# READY WHEN CDP ANSWERS, said once on stdout so a caller can wait for the line. Waited for first with
# a TCP connect (socat, about 1 ms; a python per try was 71 ms of CPU, while Chromium starts), then
# asked once to answer over HTTP. (Chromium 156 writes no DevToolsActivePort for a fixed port: MEASURED.)
i=0
until socat -u OPEN:/dev/null TCP:127.0.0.1:9223,connect-timeout=1 2>/dev/null || ! kill -0 "$BROWSER" 2>/dev/null || [ "$i" -ge 600 ]; do
    i=$((i + 1))
    sleep 0.05
done
until python3 -c 'import urllib.request as u; u.urlopen("http://127.0.0.1:9223/json/version", timeout=1)' 2>/dev/null; do
    if ! kill -0 "$BROWSER" 2>/dev/null; then
        echo "kern-browser: Chromium exited before its DevTools port opened; its log:" >&2
        tail -n 20 "$RUN/chromium.log" >&2 || true
        oom_note
        exit 72
    fi
    i=$((i + 1))
    [ "$i" -lt 600 ] || { echo "kern-browser: DevTools did not answer in 30 s" >&2; exit 73; }
    sleep 0.05
done
echo "kern-browser: ready, DevTools on port 9222"

# CHROMIUM'S ZYGOTE IS A PART TOO: every renderer is forked from it (in its own namespaces), and
# Chromium does not start another. MEASURED: at the box's task cap the zygote could not fork and died,
# and Chromium stayed up, answering DevTools with pages no renderer would ever draw. The sandboxed one
# (not --no-zygote-sandbox), found once ready. `zygot[e]`, so grep does not find its own command line.
ZYGOTE=""
for f in $(grep -la -e '--type=zygot[e]' /proc/[0-9]*/cmdline 2>/dev/null); do
    grep -qa -e '--no-zygote-sandbox' "$f" 2>/dev/null && continue
    ZYGOTE=${f#/proc/}; ZYGOTE=${ZYGOTE%/cmdline}
    break
done
[ -n "$ZYGOTE" ] && PARTS="$PARTS $ZYGOTE:zygote"

# A PART THAT ENDS ENDS THE BOX, Chromium or a helper. MEASURED before: SIGUSR1 to x11vnc killed it,
# and the box stayed up with `kern browser ls` still printing a desktop that no longer answered; the
# same held for the DevTools relay. Checked twice a second; `sleep & wait` so `kern stop`'s trap runs
# at once rather than after the sleep.
# ALIVE IS NOT `kill -0`: a child of this shell that ended stays a zombie until waited for, and
# `kill -0` succeeds on a zombie. The state letter in /proc says it.
# The task cap, named when it was hit: a thread that could not start is the usual first sign.
# Builtins only (`read`, no `sed`): this runs twice a second for the box's whole life.
tasks_note() {
    hits=0
    while read -r k v; do [ "$k" = max ] && hits=$v; done 2>/dev/null < /sys/fs/cgroup/pids.events
    [ "$hits" -gt 0 ] 2>/dev/null || return 1
    read -r cap 2>/dev/null < /sys/fs/cgroup/pids.max || cap=?
    echo "kern-browser: the box hit its task limit ($cap tasks, threads included) $hits times; open fewer tabs at once, or raise it: kern browser NAME --pids-limit N" >&2
}
# What a part that ended said last, from its log in $RUN (socat's: why it stopped relaying), so the
# browser's log names the cause and not only the part. Builtins only: near the task cap a `tail`
# may be the fork that is refused. The `[ -f ]` first: a redirection that fails ends this shell.
part_said() {
    [ -f "$RUN/$1.log" ] || return 0
    last=""
    while IFS= read -r l; do [ -n "$l" ] && last=$l; done 2>/dev/null < "$RUN/$1.log"
    [ -z "$last" ] || echo "kern-browser: $1 said: $last" >&2
}
# The desktop's links expired: no token is taken any more, and each open connection (a process of
# websockify's per connection) is closed. Builtins only, as the rest of the loop.
expire_desktop() {
    : > "$RUN/vnc-tokens"
    for f in /proc/[0-9]*/stat; do
        st=""
        read -r st 2>/dev/null < "$f" || [ -n "$st" ] || continue
        st=${st##*) }
        set -- $st
        if [ "${2:-}" = "$WEBSOCKIFY" ]; then
            pid=${f#/proc/}
            kill "${pid%/stat}" 2>/dev/null || true
        fi
    done
    DESKTOP_UNTIL=""
    echo "kern-browser: the desktop's links expired (KERN_BROWSER_DESKTOP_TTL): new connections are refused and open ones were closed; the browser keeps running"
}
alive() {
    st=""
    read -r st 2>/dev/null < "/proc/$1/stat" || [ -n "$st" ] || return 1
    st=${st##*) }
    [ -n "$st" ] && [ "${st%% *}" != Z ]
}
set +e
while alive "$BROWSER"; do
    # THE TASK CAP REACHED ENDS THE BOX TOO. MEASURED with a cap of 400: a tab could not get its
    # renderer ("Target crashed"), and from then on every new tab crashed though most had been closed,
    # Chromium answering DevTools all the while. A browser that may be broken is ended and the cap named.
    if [ -n "${DESKTOP_UNTIL:-}" ]; then
        read -r up _ < /proc/uptime
        [ "${up%.*}" -lt "$DESKTOP_UNTIL" ] || expire_desktop
    fi
    if tasks_note; then
        echo "kern-browser: Chromium could not start what it needed, so the browser stops" >&2
        graceful
        exit 75
    fi
    for part in $PARTS; do
        if ! alive "${part%%:*}"; then
            echo "kern-browser: ${part#*:} ended, so the browser stops (a part of it no longer answers)" >&2
            part_said "${part#*:}"
            tasks_note
            graceful
            exit 74
        fi
    done
    sleep 0.5 &
    wait $!
done
wait "$BROWSER"
code=$?
set -e
oom_note
exit "$code"
