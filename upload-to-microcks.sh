#!/usr/bin/env bash
# Uploads the Wallix OpenAPI spec into an already-running Microcks instance
# (the one installed by https://github.com/marcredhat/netskope-mock-rhel10).
#
# Defaults to the local Microcks at 127.0.0.1:8080. Override with HOST/PORT.
#
set -euo pipefail

HOST="${HOST:-127.0.0.1}"
PORT="${PORT:-8080}"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SPEC="${SCRIPT_DIR}/wallix-openapi.yaml"
[[ -f "${SPEC}" ]] || { echo "Missing wallix-openapi.yaml next to this script."; exit 1; }

echo "Waiting for Microcks at http://${HOST}:${PORT} ..."
for i in $(seq 1 60); do
  if curl -fsS "http://${HOST}:${PORT}/api/health" >/dev/null 2>&1; then
    echo "  Microcks ready."
    break
  fi
  sleep 1
done

echo "Uploading ${SPEC} ..."
RESP=$(curl -fsS -X POST \
  -F "file=@${SPEC}" \
  "http://${HOST}:${PORT}/api/artifact/upload?mainArtifact=true")
echo "Upload response: ${RESP}"

echo
echo "============================================================"
echo " Wallix mock base URL: http://${HOST}:${PORT}/rest/Wallix-Bastion/v3.12"
echo " List sessions:        http://${HOST}:${PORT}/rest/Wallix-Bastion/v3.12/sessions"
echo "============================================================"
