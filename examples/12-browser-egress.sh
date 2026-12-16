#!/bin/sh
# A browser that reaches the hosts you allow and nothing else: one --egress-allow, a comma list,
# subdomains included. Wikipedia opens, google.com is refused.
#   sh 12-browser-egress.sh
set -eu
K="${KERN:-kern}"
trap '"$K" browser rm ex-egress >/dev/null 2>&1 || true' EXIT

echo "== start it, allowed to reach wikipedia.org and wikimedia.org (and their subdomains)"
CDP=$("$K" browser ex-egress --egress-allow wikipedia.org,wikimedia.org --json | sed -n 's/.*"cdp":"\([^"]*\)".*/\1/p')

echo "== open an allowed page and a refused one, over CDP"
curl -s -X PUT "$CDP/json/new?https://en.wikipedia.org/wiki/Alan_Turing" >/dev/null
curl -s -X PUT "$CDP/json/new?https://www.google.com/" >/dev/null
sleep 6
curl -s "$CDP/json/list" | python3 -c '
import json, sys
for t in json.load(sys.stdin):
    if t["type"] == "page" and ("wikipedia" in t["url"] or "google" in t["url"]):
        print(t["url"], "->", t["title"])'
echo "(the allowed page shows its title; google.com stays on Chromium's error page, titled with its host)"
