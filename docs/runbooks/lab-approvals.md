# Human approval for the lab simulator

FR-019 records human decisions for the simulated account-session containment proposal. FR-020 lets an authorized analyst execute the approved simulation. The server binds each request to the inert `lab-session-simulator` target, its `demo-session` parameter, and the exact version of an open incident. Requests expire 15 minutes after creation.

Add `approval:request` and `approval:decide` to the intended analysts in the existing local `.secrets/analysts.json`. A reviewer needs their own analyst bearer token and must be a different person from the requester. Wazuh credentials remain separate.

| Method and path | Required capability | Behavior |
| --- | --- | --- |
| `POST /api/v1/incidents/{incident_id}/approvals` | `approval:request` | Send an empty body. The server returns the pending proposal, binding, and expiry. |
| `GET /api/v1/approvals/{approval_id}` | `approval:decide` | Read the proposal, its effective status, and any recorded decision. |
| `POST /api/v1/approvals/{approval_id}/decision` | `approval:decide` | Send JSON with `decision` set to `approved` or `rejected`, and the complete `binding` object from the proposal. |
| `POST /api/v1/approvals/{approval_id}/execute` | `playbook:execute` | Enable simulation execution first, then send JSON with the complete `binding` object from the approved proposal. |

The API returns HTTP 401 for missing or invalid credentials, 403 for missing permission or self-approval, and 409 for expired, invalidated, mismatched, or already decided requests. Incident changes invalidate the saved version. An approved request can later show an effective status of expired or invalidated while retaining its original decision and attribution. A decision records its actor, timestamp, and correlation ID alongside the immutable binding. The endpoint records decisions only.

## Run the simulator

Execution is disabled by default. Set `TANO_SIMULATION_EXECUTION_ENABLED=true` in the Compose environment and recreate the API to enable it. Assign `playbook:execute` explicitly to the intended analyst. The API loads analyst permissions at startup, so recreate it after changing those permissions. Each execution rechecks the reviewer, expiry, binding, and current incident version.

Successful execution changes the incident's synthetic demo session to `contained` in PostgreSQL. The execution reservation, state change, and outcome commit together. A second approval for an already contained incident returns HTTP 409.

## Read the verification result

FR-021 reads the committed simulator state in a separate transaction. The receipt preserves the execution outcome and records `verification_checked_at` and one of three verification statuses.

| Status | Meaning |
| --- | --- |
| `verified` | The simulator reports the incident's session as contained by this execution. |
| `failed` | The simulator state is missing or belongs to a different execution. |
| `unavailable` | The simulator state could not be read, or no verification has been recorded yet. A missing `verification_checked_at` indicates no recorded check. |

A valid replay returns the recorded result. If verification could not be saved, a valid replay checks the committed state without rerunning containment. Review failed and unavailable results before proposing another action.

Apply the migration with `docker compose up -d --build --wait` when deploying to the local lab. Run the contract and unit suite with `uv run --locked pytest -q tests/contract tests/unit`. The integration suite uses the dedicated `tano_test` database.

```powershell
docker compose build migrate
docker compose run --rm --no-deps -e TANO_RUN_POSTGRES_TEST=1 migrate .venv/bin/python -m pytest -q -p no:cacheprovider tests/integration
```
