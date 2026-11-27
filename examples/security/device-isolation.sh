#!/bin/sh
# Give a container exactly one hardware device - and nothing else.
#
# kern binds only the device you name into the box; every other host device
# stays absent (deny-by-default). Handy on edge boards: a sensor on i2c, a
# serial MCU, or a SPI peripheral - exposed to one workload, kept away from the
# rest of the system. Device access is node-granular (a whole /dev node), which
# is a real kernel boundary.
set -eu
kern="${KERN:-kern}"
# WHICH BINARY IS THIS. Printed to stderr on every run, because `${KERN:-kern}` silently
# resolves to whatever `kern` is on PATH: a validation that forgets to set KERN measures the
# INSTALLED release while believing it measured the build under test, and reports green for
# code that never ran. A wrong binary has to be visible in the output, not inferred from it.
printf '# using %s (%s)\n' "$(command -v "$kern" || echo "$kern")" "$("$kern" --version 2>&1 | head -1)" >&2


# Pick a device that actually exists on this host.
#
# GLOBBED, NOT A FIXED LIST, and a Raspberry Pi 5 is why. The list here named `/dev/spidev0.0`, and
# the Pi 5 puts its SPI on the RP1 as `/dev/spidev10.0`: MEASURED on one, this example printed "No
# i2c/serial/spi device on this host to demo with" on the board that is the best hardware for the
# demo it is refusing to run. i2c also needs enabling in raspi-config, so a stock Pi has no
# `/dev/i2c-1` either. A glob asks the host what it HAS instead of asserting what it should be called.
dev=""
for cand in /dev/i2c-* /dev/spidev* /dev/ttyUSB* /dev/ttyACM*; do
  [ -e "$cand" ] || continue
  dev="$cand"; break
done

if [ -z "$dev" ]; then
  echo "No i2c/serial/spi device on this host to demo with."
  echo "On a Pi/Jetson/Arduino you'd expose e.g. an i2c sensor:"
  echo "    kern box app --image alpine --device /dev/i2c-1 -- ./read-sensor"
  exit 0
fi

echo "==> exposing only $dev into the box (--device $dev):"
echo
"$kern" box hw --image alpine --device "$dev" -- sh -c '
  echo "  device nodes in the box:";
  ls -1 /dev | grep -E "^(i2c-|tty(USB|ACM|S)|spidev|gpiochip)" | sed "s/^/    /" || true
  echo;
  echo "  host disks in the box?";
  if ls /dev/nvme* /dev/sd* /dev/mmcblk* 2>/dev/null | grep -q .; then
    echo "    LEAK: host disks visible"; else echo "    none - host storage is not exposed"; fi
'

echo
echo "The box saw one device and nothing else."

# AND THE SAME GRANT FROM A COMPOSE FILE, which is refused by default and says why: a compose file
# obtained from anywhere must not grant itself the host's hardware. `up` stops and waits for you to
# say you meant it (`--allow-device-grants`, or `allow_device_grants` in your own kern.toml).
work="$(mktemp -d)"
stack="$work/stack.yml"
cat > "$stack" <<YML
services:
  reader:
    image: alpine
    devices: ["$dev"]
    command: ["/bin/sh", "-c", "echo '  the service sees:' \$(ls /dev/i2c-* /dev/spidev* /dev/tty[UA]* 2>/dev/null | tr '\\n' ' ')"]
YML

echo
echo "==> compose, without saying you meant it:"
"$kern" compose "$stack" -p devdemo up 2>&1 | sed -n '1,3p' | sed 's/^/  /'

echo
echo "==> compose, with --allow-device-grants:"
"$kern" compose "$stack" -p devdemo up -d --allow-device-grants >/dev/null 2>&1 || true
"$kern" logs devdemo-reader 2>/dev/null | sed 's/^/  /' | head -3
"$kern" compose "$stack" -p devdemo down >/dev/null 2>&1 || true

echo
echo "Everything is discarded on exit."
rm -rf "$work"
