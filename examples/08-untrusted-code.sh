#!/bin/sh
# Code you did not write: lock the box down, then watch the limits hold.
#   sh 08-untrusted-code.sh
set -eu
K="${KERN:-kern}"
# --security-profile untrusted: the seccomp allowlist with kill, no capabilities, a read-only root.
# --network none: a box has a NAT of its own by default, and the profile does not change that.
lock="--rm --security-profile untrusted --network none"

echo "== the root filesystem is read-only"
"$K" run $lock alpine:latest sh -c 'touch /etc/x 2>&1 || true'

echo "== no network"
"$K" run $lock alpine:latest sh -c 'wget -qT3 -O- http://example.com >/dev/null 2>&1 && echo REACHED || echo "no network"'

echo "== a syscall outside the allowlist ends the process"
"$K" run $lock alpine:latest unshare -U true || echo "   exit $?"

echo "== memory: 400 MiB under a 64 MiB cap is killed (137)"
"$K" run $lock --memory 64m alpine:latest sh -c 'dd if=/dev/zero of=/dev/null bs=400M count=1 2>/dev/null; echo "dd exit $?"'

echo "== processes: a fork loop is refused at the cap (32)"
"$K" run $lock --pids-limit 32 alpine:latest sh -c 'for i in $(seq 1 100); do sleep 5 & done' 2>&1 | tail -1 || true

echo "== one host allowed, everything else refused"
"$K" run --rm --egress-allow example.com alpine:latest sh -c 'wget -qT5 -O- http://example.com >/dev/null && echo "example.com: allowed"; wget -qT5 -O- http://neverssl.com >/dev/null 2>&1 || echo "neverssl.com: refused"'
