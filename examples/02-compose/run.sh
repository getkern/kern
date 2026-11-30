#!/bin/sh
# Bring a compose stack up, use it, take it down.
#   sh 02-compose/run.sh
set -eu
K="${KERN:-kern}"
cd "$(dirname "$0")"

"$K" compose up -d
"$K" compose ps
for _ in $(seq 1 20); do curl -s http://127.0.0.1:18082/ && break; sleep 0.5; done
"$K" compose logs db 2>&1 | tail -2
"$K" compose down
