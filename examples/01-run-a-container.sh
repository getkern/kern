#!/bin/sh
# Run a container: a web server in the background, a one-off command, and the tools around them.
#   sh 01-run-a-container.sh
set -eu
K="${KERN:-kern}"
PORT="${PORT:-18081}"

echo "== a one-off command, removed when it ends (--rm)"
"$K" run --rm alpine:latest sh -c 'echo "hello from $(cat /etc/alpine-release)"'

echo "== a web server in the background, published on localhost:$PORT"
"$K" run -d --name ex-web -p "127.0.0.1:$PORT:80" nginx:alpine
sleep 1
curl -s -o /dev/null -w "   GET localhost:$PORT -> %{http_code}\n" "http://127.0.0.1:$PORT/"

echo "== list it, read its log, run a command in it"
"$K" ps --filter name=ex-web
"$K" logs ex-web 2>&1 | tail -2
"$K" exec ex-web nginx -v

echo "== stop and remove it (a box without --rm stays until kern rm)"
"$K" rm -f ex-web
