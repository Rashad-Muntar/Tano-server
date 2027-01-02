# Evidence-linked triage

An investigation runs LangGraph triage, read-only log analysis, and evidence correlation for an open incident with linked Wazuh alerts. Tano saves one run and up to four normalized evidence snapshots in PostgreSQL. The worker calls the installed local Ollama model `llama3.2:3b` once, with a 2,048-token context, a 384-token response limit, and a 60-second deadline.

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

## Read the log findings

New reports contain a `log_analysis` section. The worker reads the immutable log snapshot by investigation ID, with at most four records. Findings report a single alert or repeated alerts by Wazuh rule, the observed timestamp range, and the stored evidence IDs behind the count.

The analysis covers the normalized alerts selected when the investigation starts. Other incidents’ alerts, raw telemetry, and live Windows logs are outside that scope. This step uses matching and counting in Python and keeps the single Ollama call for triage. Reports saved before FR-012 retain their existing format.

## Read the incident timeline

New reports include a `timeline` section. Events are ordered by Windows event time, with the source event UUID breaking ties. Each entry cites its event and its persisted evidence record. A Windows event time later than PostgreSQL evidence collection is listed under `contradictions` and cites the affected record. Review both clocks when this occurs. The timeline lists gaps such as host activity beyond the selected alerts and unavailable collection times. Earlier saved reports retain their existing format.

## Read the risk assessment

New reports include a `risk_assessment` section. Its proposed severity is the highest Wazuh severity in the saved snapshot and cites every selected alert at that level. Affected assets are Wazuh agent names observed in those alerts, each with its own evidence IDs. Confidence in compromise or impact is unknown, and the section identifies unresolved questions and missing agent names. The proposal leaves the incident's stored severity under the existing application policy. Agent names stay out of the Ollama prompt. Earlier saved reports retain their existing format.

## Read the evidence-linked report

The investigation response includes four report sections. `facts` contains the observed fields and stored event and evidence IDs. `inferences` labels the model summary as unverified and lists the derived priority and proposed severity with their citations. `uncertainties` marks unsupported conclusions and cites any timeline conflicts. `missing_information` lists data gaps and the triage suggestion for further review.

Report assembly checks that each cited evidence ID belongs to the saved investigation and that each fact and timeline entry points to the matching source event. Earlier reports retain their original format. Log analysis, timeline and risk assessment remain available as detailed sections in the same response.

## Verify with Windows telemetry

Generate two authorized Windows test events in the same five-minute UTC window after the agent becomes active, then wait for their incident links.

```powershell
eventcreate /L APPLICATION /T INFORMATION /SO TanoLab /ID 100 /D "Tano scoped log analysis A"
eventcreate /L APPLICATION /T INFORMATION /SO TanoLab /ID 100 /D "Tano scoped log analysis B"
docker compose exec -T db psql -U tano -d tano -c "SELECT l.incident_id, s.id AS event_id FROM incident_events l JOIN security_events s ON s.id=l.event_id ORDER BY s.ingested_at DESC LIMIT 5;"
```

Start the investigation for the resulting open incident and read the saved report. A valid evidence citation matches an ID in `investigation_evidence` for the run, whose event ID also appears in `incident_events` for the incident. Expect one repeated-alert finding for rule 100100 with both evidence IDs and two chronological timeline entries with the same citations and timestamps as their evidence rows. The triage report flags unknown impact, intent, and compromise. The local setup exposes the API inside the container, reachable there at `http://127.0.0.1:8000` by an authorized lab operator.

Confirm that the assessment cites the stored alerts supplying the proposed severity and the Windows lab agent name. Review its confidence and uncertainties alongside the timeline.

Check that facts match the stored alert fields, the model summary is labeled unverified, the derived conclusions have valid citations, and the report identifies both uncertainties and missing context.

Run `uv run --locked pytest -q tests/contract tests/unit` for the API and graph tests. For PostgreSQL, use the dedicated `tano_test` database and run `docker compose run --rm -e TANO_RUN_POSTGRES_TEST=1 migrate .venv/bin/python -m pytest -q -p no:cacheprovider tests/integration`.
