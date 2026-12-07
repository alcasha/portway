#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

CERT_BASE_PATH="${CERT_BASE_PATH:-${ROOT_DIR}/certs}"
CERT_PREFIX="${CERT_PREFIX:-server}"
CERT_FILE="${CERT_BASE_PATH}/${CERT_PREFIX}/${CERT_PREFIX}.crt"
KEY_FILE="${CERT_BASE_PATH}/${CERT_PREFIX}/${CERT_PREFIX}.key"

cd "${ROOT_DIR}"
go run ./server/main \
  -port "${SERVER_PORT:-8443}" \
  -tls \
  -cert "${CERT_FILE}" \
  -key "${KEY_FILE}" \
  "$@"
