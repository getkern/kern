#!/bin/sh
# The docker CLI, and programs written for the Docker API, running their containers on kern.
#   sh 10-docker-tools.sh
set -eu
K="${KERN:-kern}"
if ! command -v docker >/dev/null 2>&1; then
    echo "no docker CLI here: \`$K compat docker enable --with-cli\` installs one"; exit 0
fi
# `kern compat docker -- <command>` runs one command with DOCKER_HOST on kern's API: nothing else
# on the machine changes. `kern compat docker enable` makes it permanent (a socket of this user).
"$K" compat docker -- docker run --rm alpine:latest echo "docker run, answered by kern"
"$K" compat docker -- docker images --format '{{.Repository}}:{{.Tag}}' | head -3
