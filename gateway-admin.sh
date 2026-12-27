#!/usr/bin/env bash
# The management container is offline, has no Docker socket, and accepts public keys on stdin.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
umask 077
if [[ ${1:-} == init ]]; then
    mkdir -p .gateway
    docker build -f docker/Dockerfile.gateway -t local/ssh-honeypot-gateway:lab . </dev/null >&2
fi
if [[ ! -d .gateway || -L .gateway ]]; then
    echo 'Initialize a private .gateway directory with the init command first.' >&2
    exit 1
fi
exec docker run --rm -i --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
    --mount "type=bind,source=$PWD/.gateway,target=/state" \
    local/ssh-honeypot-gateway:lab python -m gateway.admin "$@"
