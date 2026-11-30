#!/bin/sh
# A sandbox from the shell: code runs with no network, a read-only root and no capabilities.
#   sh 03-sandbox-from-the-shell.sh
set -eu
K="${KERN:-kern}"

echo "== one-off: prints what the code printed, exits with its code"
"$K" sandbox run 'print(6 * 7)'

echo "== no network by default, --net opens it"
"$K" sandbox run 'import urllib.request as u; u.urlopen("https://example.com", timeout=3)' 2>&1 | tail -1

echo "== one sandbox that stays up between calls"
"$K" sandbox create ex-dev
"$K" sandbox exec ex-dev 'open("/tmp/n", "w").write("1")'
"$K" sandbox exec ex-dev 'print("state kept:", open("/tmp/n").read())'
"$K" sandbox ls
"$K" sandbox rm ex-dev

echo "== what ran, and how it ended"
"$K" sandbox history -n 3
