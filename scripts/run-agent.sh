#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

AGENT_ID="${AGENT_ID:-office-1}"
CERT_BASE_PATH="${CERT_BASE_PATH:-${ROOT_DIR}/certs}"
AGENT_SERVER="${AGENT_SERVER:-localhost:8443}"
AGENT_CERT="${AGENT_CERT:-${CERT_BASE_PATH}/agents/${AGENT_ID}/agent.crt}"
AGENT_KEY="${AGENT_KEY:-${CERT_BASE_PATH}/agents/${AGENT_ID}/agent.key}"
AGENT_CA="${AGENT_CA:-${CERT_BASE_PATH}/ca/ca.crt}"

cd "${ROOT_DIR}"
go run ./agent/main \
  -server "${AGENT_SERVER}" \
  -cert "${AGENT_CERT}" \
  -key "${AGENT_KEY}" \
  -ca "${AGENT_CA}" \
  "$@"
