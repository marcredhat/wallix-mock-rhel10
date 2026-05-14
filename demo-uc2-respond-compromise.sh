#!/usr/bin/env bash
# Use Case 2: SentinelOne raises a MALICIOUS verdict (e.g., credential-theft
# TTPs such as LSASS access). Respond via Wallix Bastion:
#   1) Terminate all active privileged sessions for the affected user
#   2) Rotate passwords on every target account that user has access to
#   3) Lock the user in Bastion
#   4) Write audit note back to the SentinelOne threat
#
# End-to-end logic runs against the Microcks-hosted Wallix mock.
#
# Env:
#   HOST=127.0.0.1 PORT=8080 WALLIX_TOKEN=dummy
#   THREAT_USER=alice  THREAT_ID=T-12345  THREAT_HASH=...
#
set -euo pipefail

HOST="${HOST:-127.0.0.1}"
PORT="${PORT:-8080}"
WALLIX_TOKEN="${WALLIX_TOKEN:-dummy}"
BASE="http://${HOST}:${PORT}/rest/Wallix-Bastion/v3.12"

THREAT_ID="${THREAT_ID:-T-$(date +%s)}"
THREAT_USER="${THREAT_USER:-alice}"
THREAT_HASH="${THREAT_HASH:-d41d8cd98f00b204e9800998ecf8427e}"
S1_TTP="${S1_TTP:-credential-theft (LSASS access)}"

BOLD=$'\033[1m'; DIM=$'\033[2m'; GREEN=$'\033[32m'; YEL=$'\033[33m'; RED=$'\033[31m'; CYAN=$'\033[36m'; OFF=$'\033[0m'
step() { echo; echo "${BOLD}${CYAN}=== $1 ===${OFF}"; }
note() { echo "${DIM}$*${OFF}"; }
val()  { echo "${BOLD}${GREEN}$*${OFF}"; }
warn() { echo "${BOLD}${YEL}$*${OFF}"; }
bad()  { echo "${BOLD}${RED}$*${OFF}"; }
pretty() { if command -v jq >/dev/null 2>&1; then jq .; else cat; fi; }

step "0. Simulated SentinelOne malicious threat"
cat <<EOF
${DIM}{
  "threat": {
    "id":             "${THREAT_ID}",
    "affected_user":  "${THREAT_USER}",
    "fileSha256":     "${THREAT_HASH}",
    "ttps":           ["${S1_TTP}"],
    "classification": "Malware",
    "confidenceLevel": "malicious"
  }
}${OFF}
EOF

step "1. Find live Wallix sessions for ${THREAT_USER}"
note "GET ${BASE}/sessions?user_name=${THREAT_USER}&state=active"
SESSIONS=$(curl -sS -G "${BASE}/sessions" \
  -H "X-Auth-Token: ${WALLIX_TOKEN}" \
  --data-urlencode "user_name=${THREAT_USER}" \
  --data-urlencode "state=active")
echo "${SESSIONS}" | pretty
SESS_IDS=( $(echo "${SESSIONS}" | jq -r '.[].id') )
echo "  Sessions to terminate: $(val "${SESS_IDS[*]:-(none)}")"

step "2. Terminate each active session"
TERMINATED=()
for sid in "${SESS_IDS[@]}"; do
  note "DELETE ${BASE}/sessions/${sid}"
  RESP=$(curl -sS -X DELETE "${BASE}/sessions/${sid}" \
    -H "X-Auth-Token: ${WALLIX_TOKEN}")
  echo "${RESP}" | pretty
  TERMINATED+=( "${sid}" )
done
echo "  Terminated: $(val "${TERMINATED[*]:-(none)}")"

step "3. List target accounts authorized for ${THREAT_USER}"
note "GET ${BASE}/targetaccounts?user_name=${THREAT_USER}"
ACCTS=$(curl -sS -G "${BASE}/targetaccounts" \
  -H "X-Auth-Token: ${WALLIX_TOKEN}" \
  --data-urlencode "user_name=${THREAT_USER}")
echo "${ACCTS}" | pretty
ACCT_IDS=$(echo "${ACCTS}" | jq -c '[.[].id]')

step "4. Rotate credentials on those accounts"
note "POST ${BASE}/passwordchanges"
ROTATE_BODY=$(jq -n --argjson ids "${ACCT_IDS}" --arg id "${THREAT_ID}" \
  '{accounts:$ids, reason:("S1 malicious verdict on user, threat=" + $id)}')
note "body: ${ROTATE_BODY}"
ROTATE_RESP=$(curl -sS -X POST "${BASE}/passwordchanges" \
  -H "X-Auth-Token: ${WALLIX_TOKEN}" \
  -H "Content-Type: application/json" \
  -d "${ROTATE_BODY}")
echo "${ROTATE_RESP}" | pretty
JOB=$(echo "${ROTATE_RESP}" | jq -r '.job_id // "unknown"')
val "  Rotation job: ${JOB}"

step "5. Lock the user in Wallix Bastion"
note "PUT ${BASE}/users/${THREAT_USER}"
LOCK_RESP=$(curl -sS -X PUT "${BASE}/users/${THREAT_USER}" \
  -H "X-Auth-Token: ${WALLIX_TOKEN}" \
  -H "Content-Type: application/json" \
  -d "{\"is_locked\":true,\"comment\":\"Locked by S1 Hyperautomation, threat=${THREAT_ID}\"}")
echo "${LOCK_RESP}" | pretty

step "6. Audit note that would be added to SentinelOne threat ${THREAT_ID}"
N_TERM=${#TERMINATED[@]}
N_ACC=$(echo "${ACCT_IDS}" | jq 'length')
NOTE_TEXT="Wallix response: terminated ${N_TERM} session(s), requested rotation on ${N_ACC} target account(s) (job=${JOB}), locked user ${THREAT_USER}."
echo "${DIM}POST /web/api/v2.1/threats/notes${OFF}"
jq -n \
  --arg text "${NOTE_TEXT}" \
  --arg id "${THREAT_ID}" \
  --argjson sessions "$(printf '%s\n' "${TERMINATED[@]}" | jq -R . | jq -s .)" \
  --argjson accounts "${ACCT_IDS}" \
  --arg job "${JOB}" \
  '{data:{text:$text, terminated_sessions:$sessions, rotated_accounts:$accounts, rotation_job:$job}, filter:{ids:[$id]}}'

echo
echo "${BOLD}${GREEN}Use Case 2: end-to-end run complete.${OFF}"
