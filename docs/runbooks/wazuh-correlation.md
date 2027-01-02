# Wazuh detection and incident correlation

The worker evaluates the stored canonical event. Wazuh rule `100100` at severity `5` or higher opens an incident. Related alerts share a source, Wazuh agent ID, rule and fixed five-minute UTC window based on the event time. Each window includes its start and excludes its end. For example, `16:00:00Z` through just before `16:05:00Z` share a window. An event at `16:05:00Z` starts a different window.

PostgreSQL keeps one incident per correlation key and a link to each matched event. The incident starts in `open` status and keeps the highest severity of its linked events. A completed event keeps its existing link on replay.

## Start the worker and broker

Use the local PostgreSQL and Wazuh secrets described in the [ingestion runbook](wazuh-ingestion.md). In PowerShell 7, generate the additional Phase 3 files once and retain them with the lab volumes.

```powershell
if ((Test-Path .secrets/worker-password) -or (Test-Path .secrets/redis.conf)) {
    throw "Reuse the existing worker and broker secrets."
}
$worker = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
$broker = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
Set-Content -LiteralPath .secrets/worker-password -Value $worker -Encoding ascii
Set-Content -LiteralPath .secrets/worker-url -Value "postgresql+psycopg://tano_worker:${worker}@db:5432/tano" -Encoding ascii
Set-Content -LiteralPath .secrets/redis.conf -Value @('appendonly yes', "requirepass $broker") -Encoding ascii
Set-Content -LiteralPath .secrets/broker-url -Value "redis://:${broker}@broker:6379/0" -Encoding ascii
```

Before starting Compose, configure the [local analyst credentials](incident-lifecycle.md#configure-the-local-lab). The worker uses separate PostgreSQL credentials and reads only the normalized fields needed for detection. Redis is an authenticated broker on its own internal network. Wazuh continues to reach the API through the existing private webhook network.

## Verify correlation in the Windows lab

Wait for the Windows lab agent to become active. Send two test events within the same five-minute window.

```powershell
eventcreate /L APPLICATION /T INFORMATION /SO TanoLab /ID 100 /D "Tano correlation check A"
eventcreate /L APPLICATION /T INFORMATION /SO TanoLab /ID 100 /D "Tano correlation check B"
docker compose logs --tail=15 worker
docker compose exec -T db psql -U tano -d tano -c "SELECT i.id, i.window_start, i.status, i.severity, count(*) AS links FROM incidents i JOIN incident_events e ON e.incident_id=i.id GROUP BY i.id ORDER BY i.updated_at DESC LIMIT 3;"
```

For the test pair, expect one incident with both links. Replay either source alert using the [ingestion runbook](wazuh-ingestion.md#deliver-and-replay-a-real-alert). The webhook returns the original event ID and the worker leaves the incident ID and its links intact.

## Recover a pending item

The webhook stores the event and its pending state before publishing the job. A publish failure returns HTTP `503` with `event_saved_queue_unavailable` and a correlation ID. After the broker recovers, replay the same Wazuh alert. The worker commits the outcome and any incident link in one transaction. Alerts already stored when this migration runs are marked pending and can be scheduled by replay.

Operators with lab database and Docker access can inspect pending event IDs and requeue one using its stored Tano UUID.

```powershell
docker compose exec -T db psql -U tano -d tano -c "SELECT event_id FROM event_processing WHERE outcome='pending' LIMIT 20;"
$eventId = [guid](Read-Host 'Stored Tano event ID')
docker compose exec -T worker .venv/bin/celery -A tano.worker call tano.detect_event --args (ConvertTo-Json -Compress -InputObject @($eventId.ToString()))
```

Run `uv run --locked pytest -q tests/contract tests/unit` for request and rule checks. Run the PostgreSQL suite against the separate `tano_test` database described in the ingestion runbook using `docker compose run --rm -e TANO_RUN_POSTGRES_TEST=1 migrate .venv/bin/python -m pytest -q -p no:cacheprovider tests/integration`.
