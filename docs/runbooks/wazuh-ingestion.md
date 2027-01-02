# Wazuh alert ingestion

The webhook accepts the Phase 1 Windows Application alert from provider `TanoLab`, event ID `100`, decoded as `windows_eventchannel` and matched by Wazuh rule `100100`. See the [sanitized alert fixture](../../tests/fixtures/wazuh/windows-application-100100.json) and [Phase 1 lab setup](https://github.com/Rashad-Muntar/Tano-server/pull/1).

## Start Tano and PostgreSQL

Run from the repository root in PowerShell 7. Generate the files once for a new lab, then keep them with the corresponding PostgreSQL volume.

```powershell
if (Test-Path -LiteralPath .secrets) { throw "Reuse the existing local secrets." }
New-Item -ItemType Directory -Path .secrets
$owner = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
$writer = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
$token = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
Set-Content -LiteralPath .secrets/postgres-password -Value $owner -Encoding ascii
Set-Content -LiteralPath .secrets/ingest-password -Value $writer -Encoding ascii
Set-Content -LiteralPath .secrets/migration-url -Value "postgresql+psycopg://tano:${owner}@db:5432/tano" -Encoding ascii
Set-Content -LiteralPath .secrets/database-url -Value "postgresql+psycopg://tano_ingest:${writer}@db:5432/tano" -Encoding ascii
Set-Content -LiteralPath .secrets/wazuh-token -Value $token -Encoding ascii

```

Before starting Compose, add the [worker and broker secrets](wazuh-correlation.md#start-the-worker-and-broker). The migration task uses the schema owner. The API role can insert events and read identity columns. A separate database owner is required to inspect raw bytes or maintain the stored rows. The Wazuh bearer token is separate from these database credentials and from agent enrollment. The API and dashboard bind to loopback in Compose. PostgreSQL stays on the internal storage network, and Wazuh reaches Tano on the private webhook network.

## Deliver and replay a real alert

From the repository root, connect the running Phase 1 manager. Rerun the connector after restarting or recreating the manager container, since the container reloads its Phase 1 configuration.

```powershell
./docker/wazuh/connect-lab.ps1
docker exec tano-wazuh-lab-manager-1 /var/ossec/bin/agent_control -lc
```

Wait for `tano-windows-lab` to become active. Create one benign event and check the delivery.

```powershell
eventcreate /L APPLICATION /T INFORMATION /SO TanoLab /ID 100 /D "Tano lab webhook check"
docker compose logs --tail=10 api
docker compose exec -T db psql -U tano -d tano -c "SELECT id, source_event_id, schema_version, octet_length(raw_payload) AS raw_bytes FROM security_events ORDER BY ingested_at DESC LIMIT 1;"
```

The API log should show HTTP `201` and the database query should return the new Tano event UUID. Supply the row's Wazuh source ID to replay the same alert.

```powershell
$sourceId = Read-Host 'Stored Wazuh source event ID'
$replay = @"
import json, subprocess, sys, tempfile
from pathlib import Path

source_id = sys.argv[1]
with Path("/var/ossec/logs/alerts/alerts.json").open("rb") as stream:
    for line in stream:
        alert = json.loads(line)
        if alert.get("id") == source_id and alert.get("rule", {}).get("id") == "100100":
            break
    else:
        raise SystemExit("Lab alert not found")

with tempfile.NamedTemporaryFile() as sample:
    sample.write(line)
    sample.flush()
    subprocess.run([
        "/var/ossec/integrations/custom-tano", sample.name, "",
        "http://tano-webhook:8000/api/v1/ingestion/wazuh/alerts",
    ], check=True)
"@
$replay | docker exec -i tano-wazuh-lab-manager-1 /var/ossec/framework/python/bin/python3 - $sourceId
```

The replay prints HTTP `200` and the same Tano UUID. The table must still contain one row for that Wazuh source ID.

## Webhook contract

| Request or result | Behavior |
| --- | --- |
| Request | `POST /api/v1/ingestion/wazuh/alerts` with `Authorization: Bearer <token>` and `Content-Type: application/json`. Body limit is 64 KiB. |
| New event | HTTP `201` with `event_id` and `created: true`, after the transaction commits. |
| Replay | HTTP `200` with the original `event_id` and `created: false`. The first stored bytes and normalized record are preserved. |
| Rejection | HTTP `401` for missing or invalid credentials, `413` for size, `415` for media type, `422` for malformed or unsupported JSON, `503` if storage could not be confirmed, or `503` with `event_saved_queue_unavailable` if the event was stored but publishing could not be confirmed. Errors carry a correlation ID and omit alert content. |

Canonical events store UTC source and manager alert times, a PostgreSQL ingestion time, source identity, asset ID, severity and schema version 1. PostgreSQL timestamps use microsecond precision. The original input bytes preserve the full source timestamp and other Wazuh fields.

Run `uv run --locked pytest -q tests/contract` for HTTP and liveness checks. For the PostgreSQL concurrency test, create the dedicated database once with `docker compose exec -T db createdb -U tano tano_test`, then run `docker compose run --rm -e TANO_RUN_POSTGRES_TEST=1 migrate .venv/bin/python -m pytest -q -p no:cacheprovider tests/integration/test_postgres_wazuh.py`.
