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
PLATFORMS="${PLATFORMS:-linux/amd64,linux/arm64}"
TAG="${IMAGE_NAME}:${VER}"

if [ -n "${REGISTRY:-}" ]; then
    TAG="${REGISTRY%/}/${TAG}"
    docker buildx build --progress=plain \
        --platform "${PLATFORMS}" \
        -f "${ROOT_DIR}/docker/Dockerfile.server" \
        -t "${TAG}" \
        --push \
        "${ROOT_DIR}"
else
    docker build --progress=plain \
        -f "${ROOT_DIR}/docker/Dockerfile.server" \
        -t "${TAG}" \
        "${ROOT_DIR}"
fi
