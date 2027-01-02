# Incident assignment, updates, and closure

Detecting a matching Wazuh event creates an open incident. Analyst mutations use a separate bearer token for each configured analyst. Each token grants only the permissions listed for that identity.

## Configure the local lab

Reuse the PostgreSQL, Wazuh, and worker secrets described in the [correlation runbook](wazuh-correlation.md). Run from the repository root in PowerShell 7. Generate the additional files once for a new lifecycle setup.

```powershell
if ((Test-Path .secrets/incident-password) -or (Test-Path .secrets/analysts.json)) {
    throw "Reuse the existing incident database and analyst credentials."
}
$incidentPassword = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
$leadToken = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
$triageToken = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
Set-Content -LiteralPath .secrets/incident-password -Value $incidentPassword -Encoding ascii
Set-Content -LiteralPath .secrets/incident-database-url -Value "postgresql+psycopg://tano_incident_api:${incidentPassword}@db:5432/tano" -Encoding ascii
@{analysts = @(
    @{id = 'lab-lead'; token = $leadToken; permissions = @('incident:assign', 'incident:update', 'incident:close', 'investigation:start', 'investigation:read')},
    @{id = 'lab-triage'; token = $triageToken; permissions = @('incident:update')}
)} | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath .secrets/analysts.json -Encoding ascii
docker compose up -d --build --wait
```

The backend reads this configuration at startup. Restart the API after changing analyst credentials or permissions. The private API can be exercised over HTTP from inside its container. The separate analyst database role reads the lifecycle columns, updates permitted fields, and appends a mutation audit record.

## API

Use `Authorization: Bearer <analyst-token>` and send `application/json` for assignment and updates. Successful requests return HTTP `200`, the incident fields, and a correlation ID.

| Operation | Required permission | Request |
| --- | --- | --- |
| `PUT /api/v1/incidents/{id}/assignment` | `incident:assign` | `{"assignee_id":"lab-triage"}` assigns or reassigns an open incident to a configured analyst. |
| `PATCH /api/v1/incidents/{id}` | `incident:update` | Send one or more of `title`, `description`, and `severity`. Severity is an integer from 0 through 16. Use `null` to clear the description. |
| `POST /api/v1/incidents/{id}/close` | `incident:close` | Send an empty body to close an open incident and record its closure time. |

| Outcome | HTTP status |
| --- | --- |
| Missing or invalid analyst credential, including a Wazuh token | `401` |
| Analyst lacks the required permission | `403` |
| Incident ID does not exist | `404` |
| Assignment, update, or repeated closure of a closed incident | `409` |
| Invalid payload or unknown assignee | `422` |

Successful changes and their audit record commit together. Audit records contain the actor, incident, operation, timestamp, and correlation ID. The incident keeps its original alert links when assigned, edited, or closed. A later related alert can add an evidence link in the original correlation window while the incident stays closed and its severity and lifecycle timestamps are preserved.

For HTTP and rule tests, run `uv run --locked pytest -q tests/contract tests/unit`. For PostgreSQL tests, use the separate `tano_test` database described in the [ingestion runbook](wazuh-ingestion.md) and run `docker compose run --rm -e TANO_RUN_POSTGRES_TEST=1 migrate .venv/bin/python -m pytest -q -p no:cacheprovider tests/integration`.

The [triage runbook](wazuh-triage.md) describes the separate investigation permissions and the local model setup.
