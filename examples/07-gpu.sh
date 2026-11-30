#!/bin/sh
# An NVIDIA card in a container, in a sandbox and in a compose service (Linux and WSL2).
#   sh 07-gpu.sh
set -eu
K="${KERN:-kern}"
if [ ! -e /dev/nvidia0 ] && [ ! -e /dev/dxg ]; then
    echo "no NVIDIA card here (no /dev/nvidia0, no /dev/dxg): nothing to show"; exit 0
fi
# The host's driver library comes with the card, so any image works: no CUDA image needed.
probe='import ctypes; c = ctypes.CDLL("libcuda.so.1"); assert c.cuInit(0) == 0; n = ctypes.create_string_buffer(100); c.cuDeviceGetName(n, 100, 0); print("CUDA sees", n.value.decode())'

echo "== a container with --gpus all"
"$K" run --rm --gpus all python:3.12-slim python3 -c "$probe"

echo "== the same without --gpus: no card, no driver library"
"$K" run --rm python:3.12-slim python3 -c "$probe" 2>&1 | tail -1 || true

echo "== a sandbox with --gpus all"
"$K" sandbox run --gpus all "$probe"

echo "== a compose service that reserves the card, as Compose files write it"
dir=$(mktemp -d)
cat > "$dir/compose.yaml" <<YAML
services:
  cuda:
    image: python:3.12-slim
    command: ["python3", "-c", '$probe']
    deploy:
      resources:
        reservations:
          devices:
            - capabilities: [gpu]
YAML
# A compose file gets a device only when you say so on the command line.
(cd "$dir" && "$K" compose up --allow-device-grants 2>&1 | grep "CUDA sees" && "$K" compose down >/dev/null)
rm -f "$dir/compose.yaml" && rmdir "$dir"
