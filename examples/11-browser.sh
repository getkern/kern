#!/bin/sh
# A browser for an AI agent: Chromium in a box, its own sandbox on, driven over CDP on 127.0.0.1.
#   sh 11-browser.sh
set -eu
K="${KERN:-kern}"
trap '"$K" rm -f ex-browser >/dev/null 2>&1 || true' EXIT

echo "== start one, as a program reads it (--json)"
J=$("$K" browser ex-browser --json)
echo "$J"
CDP=$(echo "$J" | sed -n 's/.*"cdp":"\([^"]*\)".*/\1/p')

echo "== open a page over CDP, then list the tabs"
curl -s -X PUT "$CDP/json/new?https://example.com" >/dev/null
sleep 2
curl -s "$CDP/json/list" | grep -o '"title": "[^"]*"'

echo "== Chromium's own sandbox: every renderer in a user namespace of its own, seccomp on"
"$K" exec ex-browser sh -c 'for p in /proc/[0-9]*; do
  case "$(tr "\0" " " < $p/cmdline 2>/dev/null)" in *type=renderer*)
    echo "renderer: seccomp $(grep Seccomp: $p/status | cut -f2), own user namespace: $([ "$(readlink $p/ns/user)" != "$(readlink /proc/1/ns/user)" ] && echo yes || echo no)"; break;;
  esac; done'

echo "== what is running, and its URLs again"
"$K" browser ls
