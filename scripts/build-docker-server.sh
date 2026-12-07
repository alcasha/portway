#!/usr/bin/env bash
set -euo pipefail

if [ -z "${1:-}" ]; then
    echo "Usage: $0 <version>"
    echo "Example: $0 1.2.3"
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

VER="$1"
IMAGE_NAME="${IMAGE_NAME:-portway-server}"
TAG="${IMAGE_NAME}:${VER}"
if [ -n "${REGISTRY:-}" ]; then
    TAG="${REGISTRY%/}/${TAG}"
fi

docker build --progress=plain -f "${ROOT_DIR}/docker/Dockerfile.server" \
    -t "${TAG}" \
    "${ROOT_DIR}"

if [ -n "${REGISTRY:-}" ]; then
    docker push "${TAG}"
fi
