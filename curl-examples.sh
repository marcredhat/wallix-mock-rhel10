#!/usr/bin/env bash
# curl examples for every operation in the Wallix subset OpenAPI, served via Microcks.
# Microcks prefix: /rest/Wallix-Bastion/v3.12
#
# Env: HOST PORT WALLIX_TOKEN
#   ./curl-examples.sh             # run all
#   ./curl-examples.sh sessions    # one op
#
set -euo pipefail

HOST="${HOST:-127.0.0.1}"
PORT="${PORT:-8080}"
WALLIX_TOKEN="${WALLIX_TOKEN:-dummy}"
PREFIX="/rest/Wallix-Bastion/v3.12"
BASE="http://${HOST}:${PORT}${PREFIX}"

H_AUTH=(-H "X-Auth-Token: ${WALLIX_TOKEN}")
H_JSON=(-H "Content-Type: application/json" -H "Accept: application/json")

pretty() { if command -v jq >/dev/null 2>&1; then jq .; else cat; fi; }

version() {
  echo "==> GET ${PREFIX}/version"
  curl -sS "${BASE}/version" "${H_AUTH[@]}" | pretty
}

sessions() {
  echo "==> GET ${PREFIX}/sessions?user_name=alice&state=active"
  curl -sS -G "${BASE}/sessions" "${H_AUTH[@]}" \
    --data-urlencode 'user_name=alice' \
    --data-urlencode 'state=active' | pretty
}

session_detail() {
  local id="${1:-sess-9f2a}"
  echo "==> GET ${PREFIX}/sessions/${id}"
  curl -sS "${BASE}/sessions/${id}" "${H_AUTH[@]}" | pretty
}

terminate_session() {
  local id="${1:-sess-9f2a}"
  echo "==> DELETE ${PREFIX}/sessions/${id}"
  curl -sS -X DELETE "${BASE}/sessions/${id}" "${H_AUTH[@]}" | pretty
}

recordings() {
  echo "==> GET ${PREFIX}/sessionrecordings?user_name=alice"
  curl -sS -G "${BASE}/sessionrecordings" "${H_AUTH[@]}" \
    --data-urlencode 'user_name=alice' | pretty
}

targetaccounts() {
  echo "==> GET ${PREFIX}/targetaccounts?user_name=alice"
  curl -sS -G "${BASE}/targetaccounts" "${H_AUTH[@]}" \
    --data-urlencode 'user_name=alice' | pretty
}

passwordchange() {
  echo "==> POST ${PREFIX}/passwordchanges"
  curl -sS -X POST "${BASE}/passwordchanges" \
    "${H_AUTH[@]}" "${H_JSON[@]}" \
    -d '{"accounts":["ta-1001","ta-1002"],"reason":"S1 malicious verdict"}' | pretty
}

lock_user() {
  local u="${1:-alice}"
  echo "==> PUT ${PREFIX}/users/${u}"
  curl -sS -X PUT "${BASE}/users/${u}" \
    "${H_AUTH[@]}" "${H_JSON[@]}" \
    -d '{"is_locked":true,"comment":"Locked by S1 Hyperautomation"}' | pretty
}

usage() {
  cat <<EOF
Operations (served via Microcks at ${BASE}):
  version              GET    /version
  sessions             GET    /sessions
  session_detail [id]  GET    /sessions/{id}      (default sess-9f2a)
  terminate_session [id]  DELETE /sessions/{id}   (default sess-9f2a)
  recordings           GET    /sessionrecordings
  targetaccounts       GET    /targetaccounts
  passwordchange       POST   /passwordchanges
  lock_user [name]     PUT    /users/{name}       (default alice)
  all                  run every operation (default)
EOF
}

cmd="${1:-all}"
case "$cmd" in
  version|sessions|session_detail|terminate_session|recordings|targetaccounts|passwordchange|lock_user)
    shift || true; "$cmd" "$@" ;;
  all)
    version; sessions; session_detail; recordings; targetaccounts; passwordchange; lock_user
    echo; echo "(terminate_session demonstrated separately to avoid mid-suite side-effects on a stateful mock)"
    terminate_session ;;
  -h|--help|help) usage ;;
  *) echo "Unknown: $cmd"; usage; exit 1 ;;
esac
