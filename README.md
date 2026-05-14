# SentinelOne x Wallix Bastion - Microcks Mock + Joint Use Cases

Companion to [`marcredhat/netskope-mock-rhel10`](https://github.com/marcredhat/netskope-mock-rhel10).
Reuses the same Microcks Uber instance running on RHEL 10. No separate
container stack is required — we just upload the Wallix OpenAPI subset and
hit it on the same port.

Mock URL prefix after upload: `http://<host>:8080/rest/Wallix-Bastion/v3.12`

## Joint use cases modeled

### UC1 — Privileged Session Forensics on Threat Detection
Trigger: SentinelOne raises a threat (any severity) on an endpoint.

Steps the Hyperautomation workflow performs (and the demo script reproduces):
1. `GET /sessions?device=<asset>&state=active` — sessions targeting the affected asset
2. `GET /sessions?user_name=<user>&state=active` — sessions opened by the affected user
3. `GET /sessionrecordings?user_name=<user>` — recent recordings for the user
4. Derive correlation verdict (`ACTIVE_PRIVILEGED_SESSION` vs `LOW_CORRELATION`).
5. POST a note back to the S1 threat including the deduplicated session list and recording links.

### UC2 — Compromise-Driven Response (kill session + rotate creds + lock user)
Trigger: SentinelOne raises a **malicious** verdict with credential-theft TTPs.

Steps:
1. `GET /sessions?user_name=<user>&state=active` — find live sessions
2. `DELETE /sessions/{id}` per session — kill them
3. `GET /targetaccounts?user_name=<user>` — accounts the user has rights to
4. `POST /passwordchanges` with the account IDs — rotate credentials
5. `PUT /users/<user>` `{ is_locked: true }` — lock the user
6. POST audit note back to the S1 threat with the full action log.

## Contents
- `wallix-openapi.yaml` — OpenAPI 3 subset with Microcks `FALLBACK` dispatchers so any request matches the spec example.
- `upload-to-microcks.sh` — pushes the spec into the running Microcks at `http://localhost:8080`.
- `curl-examples.sh` — one curl per operation served by Microcks.
- `demo-uc1-session-forensics.sh` — end-to-end UC1 walkthrough.
- `demo-uc2-respond-compromise.sh` — end-to-end UC2 walkthrough.

## Prerequisites
- `marcredhat/netskope-mock-rhel10` already installed and running on the RHEL 10 host (provides Microcks Uber + MongoDB on port 8080).

## Install on RHEL 10
```bash
unzip wallix-mock-rhel10.zip -d wallix-mock && cd wallix-mock
chmod +x *.sh
./upload-to-microcks.sh                  # uploads the Wallix spec into Microcks
./curl-examples.sh                       # smoke-test every endpoint
./demo-uc1-session-forensics.sh          # UC1 end-to-end
./demo-uc2-respond-compromise.sh         # UC2 end-to-end
```

## Wire SentinelOne Hyperautomation to this mock
Create Connection `wallix_bastion`:
- Base URL: `http://<rhel10-host>:8080/rest/Wallix-Bastion/v3.12`
- Auth header: `X-Auth-Token: <any-string>` (mock does not enforce)

Then build a workflow that mirrors `demo-uc*.sh` step-for-step. The HTTP methods, paths and bodies in the demo scripts are exactly what the workflow's "REST" actions should issue.

## Notes
- Field names follow public Wallix references (`wbrest_samples`, the Wallix Terraform provider, Cortex XSOAR Wallix Bastion integration). Verify exact schemas against your Bastion version before production use.
- Microcks dispatch is `FALLBACK` on every operation: requests that don't match a named example fall back to `default`, so query strings can be anything.
- Mock is stateless: terminating a session does not remove it from subsequent `GET /sessions` listings. Add Microcks named examples to demo stateful flows.
