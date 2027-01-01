# Evidence-linked triage

The first investigation runs one LangGraph triage step for an open incident with linked Wazuh alerts. Tano saves one run and up to four normalized evidence snapshots in PostgreSQL. The worker calls the installed local Ollama model `llama3.2:3b` once, with a 2,048-token context, a 384-token response limit, and a 60-second deadline.

## Start the lab

Keep Ollama running on the Windows Docker Desktop host and confirm `ollama list` includes `llama3.2:3b`. Tano uses the host Ollama endpoint from the worker. The Wazuh webhook, database, and Redis keep their existing private networks. The model receives only the selected rule ID, event type, source time, source label, severity, and short evidence references.

Reuse the PostgreSQL and analyst credentials from the [incident lifecycle runbook](incident-lifecycle.md#configure-the-local-lab). Grant `investigation:start` and `investigation:read` explicitly to the analysts who need those capabilities in `.secrets/analysts.json`. Start or rebuild the stack to load the configuration.

```powershell
docker compose up -d --build --wait
```

If the Wazuh manager was restarted, reconnect its sender using the [ingestion runbook](wazuh-ingestion.md#deliver-and-replay-a-real-alert).

## Run and inspect triage

Use a configured analyst bearer token. The Wazuh integration token is a separate credential.

| Request | Required permission | Result |
| --- | --- | --- |
| `POST /api/v1/incidents/{id}/investigations` | `investigation:start` | Returns the existing or newly queued run ID and status. An open incident needs at least one linked Wazuh alert to start. |
| `GET /api/v1/incidents/{id}/investigations` | `investigation:read` | Returns the saved status, report, safe failure code, and available model usage. |

The queued run stays durable if publication fails. Repeat the authorized POST to requeue the saved request. The worker claims it atomically. If the worker stopped after claiming it, repeat the POST after 75 seconds so the worker records the interruption. This first slice keeps a failed run and its evidence available for review. It makes at most one model call for that run.

The report publishes stored facts with their evidence and source-event IDs. The model returns a short summary with one scoped evidence reference, one missing fact, and one follow-up. The summary is labeled an inference. A reference outside the evidence set fails validation. Tano derives and cites the priority rationale from the selected severity. Priority is based on the highest selected severity. It is high at 10 or above, medium from 5 through 9, and low below 5. These lab events cannot establish malicious intent, compromise, or endpoint impact.

## Verify with Windows telemetry

Generate an authorized Windows test event after the agent becomes active, then wait for its incident link.

```powershell
eventcreate /L APPLICATION /T INFORMATION /SO TanoLab /ID 100 /D "Tano evidence-linked triage check"
docker compose exec -T db psql -U tano -d tano -c "SELECT l.incident_id, s.id AS event_id FROM incident_events l JOIN security_events s ON s.id=l.event_id ORDER BY s.ingested_at DESC LIMIT 5;"
```

Start the investigation for the resulting open incident and read the saved report. A valid evidence citation matches an ID in `investigation_evidence` for the run, whose event ID also appears in `incident_events` for the incident. The model result flags the unknown impact, intent, and compromise. The local setup exposes the API inside the container, reachable there at `http://127.0.0.1:8000` by an authorized lab operator.

Run `uv run --locked pytest -q tests/contract tests/unit` for the API and graph tests. For PostgreSQL, use the dedicated `tano_test` database and run `docker compose run --rm -e TANO_RUN_POSTGRES_TEST=1 migrate .venv/bin/python -m pytest -q -p no:cacheprovider tests/integration`.
