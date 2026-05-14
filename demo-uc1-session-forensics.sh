#!/usr/bin/env bash
# Use Case 1: SentinelOne raises a threat on an endpoint. Enrich the threat
# with active/recent privileged sessions from Wallix Bastion that targeted
# that endpoint or were opened by the affected user, including the session
# recording reference.
#
# End-to-end logic runs against the Microcks-hosted Wallix mock.
#
# Env:
#   HOST=127.0.0.1 PORT=8080 WALLIX_TOKEN=dummy
#   THREAT_ASSET=db-prod-01.corp  THREAT_USER=alice  THREAT_ID=T-12345
#
set -euo pipefail

HOST="${HOST:-127.0.0.1}"
PORT="${PORT:-8080}"
WALLIX_TOKEN="${WALLIX_TOKEN:-dummy}"
BASE="http://${HOST}:${PORT}/rest/Wallix-Bastion/v3.12"

THREAT_ID="${THREAT_ID:-T-$(date +%s)}"
THREAT_ASSET="${THREAT_ASSET:-db-prod-01.corp}"
THREAT_USER="${THREAT_USER:-alice}"

BOLD=$'\033[1m'; DIM=$'\033[2m'; GREEN=$'\033[32m'; YEL=$'\033[33m'; RED=$'\033[31m'; CYAN=$'\033[36m'; OFF=$'\033[0m'
step() { echo; echo "${BOLD}${CYAN}=== $1 ===${OFF}"; }
note() { echo "${DIM}$*${OFF}"; }
val()  { echo "${BOLD}${GREEN}$*${OFF}"; }
warn() { echo "${BOLD}${YEL}$*${OFF}"; }
bad()  { echo "${BOLD}${RED}$*${OFF}"; }
pretty() { if command -v jq >/dev/null 2>&1; then jq .; else cat; fi; }

step "0. Simulated SentinelOne threat payload"
cat <<EOF
${DIM}{
  "threat": {
    "id":            "${THREAT_ID}",
    "agent_host":    "${THREAT_ASSET}",
    "affected_user": "${THREAT_USER}",
    "classification": "Malware",
    "confidenceLevel": "suspicious"
  }
}${OFF}
EOF

step "1. Query Wallix active sessions on the affected asset"
note "GET ${BASE}/sessions?device=${THREAT_ASSET}&state=active"
ASSET_SESSIONS=$(curl -sS -G "${BASE}/sessions" \
  -H "X-Auth-Token: ${WALLIX_TOKEN}" \
  --data-urlencode "device=${THREAT_ASSET}" \
  --data-urlencode "state=active")
echo "${ASSET_SESSIONS}" | pretty
ASSET_COUNT=$(echo "${ASSET_SESSIONS}" | jq 'length')

step "2. Query Wallix active sessions opened by the affected user"
note "GET ${BASE}/sessions?user_name=${THREAT_USER}&state=active"
USER_SESSIONS=$(curl -sS -G "${BASE}/sessions" \
  -H "X-Auth-Token: ${WALLIX_TOKEN}" \
  --data-urlencode "user_name=${THREAT_USER}" \
  --data-urlencode "state=active")
echo "${USER_SESSIONS}" | pretty
USER_COUNT=$(echo "${USER_SESSIONS}" | jq 'length')

step "3. Fetch recent session recordings for that user"
note "GET ${BASE}/sessionrecordings?user_name=${THREAT_USER}"
RECORDINGS=$(curl -sS -G "${BASE}/sessionrecordings" \
  -H "X-Auth-Token: ${WALLIX_TOKEN}" \
  --data-urlencode "user_name=${THREAT_USER}")
echo "${RECORDINGS}" | pretty
REC_COUNT=$(echo "${RECORDINGS}" | jq 'length')

step "4. Derive enrichment summary"
echo "  Active sessions on asset (${THREAT_ASSET}): $(val ${ASSET_COUNT})"
echo "  Active sessions by user  (${THREAT_USER}):  $(val ${USER_COUNT})"
echo "  Recent recordings for user:                 $(val ${REC_COUNT})"

VERDICT="LOW_CORRELATION"
if [[ "${ASSET_COUNT}" -ge 1 || "${USER_COUNT}" -ge 1 ]]; then
  VERDICT="ACTIVE_PRIVILEGED_SESSION"
fi
case "${VERDICT}" in
  ACTIVE_PRIVILEGED_SESSION) bad  "  Verdict: ${VERDICT}" ;;
  *)                         val  "  Verdict: ${VERDICT}" ;;
esac

# Build the note body shown to S1
SESS_PAYLOAD=$(echo "${ASSET_SESSIONS}" "${USER_SESSIONS}" | jq -s 'add | unique_by(.id) | map({id, user_name, target_host, protocol, start, recording_url})')
NOTE_TEXT="Wallix enrichment: ${VERDICT}. asset_sessions=${ASSET_COUNT}, user_sessions=${USER_COUNT}, recordings=${REC_COUNT}."

step "5. Note that would be added to SentinelOne threat ${THREAT_ID}"
echo "${DIM}POST /web/api/v2.1/threats/notes${OFF}"
jq -n --arg text "${NOTE_TEXT}" --arg id "${THREAT_ID}" --argjson sess "${SESS_PAYLOAD}" \
  '{data:{text:$text, related_wallix_sessions:$sess}, filter:{ids:[$id]}}'

if [[ "${VERDICT}" == "ACTIVE_PRIVILEGED_SESSION" ]]; then
  step "6. Analyst verdict update on S1 threat (escalate)"
  echo "${DIM}POST /web/api/v2.1/threats/analyst-verdict${OFF}"
  jq -n --arg id "${THREAT_ID}" \
    '{data:{analystVerdict:"suspicious"}, filter:{ids:[$id]}}'
fi

echo
echo "${BOLD}${GREEN}Use Case 1: end-to-end run complete.${OFF}"
