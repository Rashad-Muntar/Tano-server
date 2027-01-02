# Remaining release checks

This follow-up uses the PR #16 baseline. It adds a broader labelled detector check, a fresh application install, bounded load profiles, and a [threat-model review](../threat-model/windows-lab.md). The authorized Windows agent and Wazuh manager remained connected to the original lab. The isolated install used the same Windows host and local Ollama.

## Reproduction

1. Create a new checkout and fresh credentials using the [ingestion](wazuh-ingestion.md), [correlation](wazuh-correlation.md), [incident lifecycle](incident-lifecycle.md), and [dashboard](analyst-dashboard.md) runbooks. Use distinct Docker project and image names, a distinct webhook network name, and loopback port 8081 when running beside the original lab. Keep simulation disabled.
2. Verify that the new project has no existing volumes before running Compose with `up -d --build --wait`. Confirm migration head `0010_investigation_recovery`, an empty event store, an authenticated dashboard health response, and delivery of the packaged frontend assets.
3. Run `python scripts/release_load.py --seconds 180 --rate 4` from that worktree. Run the 60-second variant with the same rate in a second pass. In the second pass stop only the isolated worker after approximately 12 seconds, leave it stopped for 15 seconds, and restart it. Keep the broker, API and database running.
4. Compare the script's created, matched and ignored totals with the rows for the reported run ID in `security_events` and `event_processing`. Check that matched events have one incident link each and ignored events have none. Confirm replays returned the same event IDs. Restart the isolated API and recheck health and persisted counts.
5. Run `pytest -q -s -p no:cacheprovider tests/evaluation` for the labelled results and UTC correlation boundaries.

The load script uses one sequential client, a 5-second request timeout, a fixed loopback port, test-only payloads, and a maximum configured rate of five requests per second. It allows neither proxy use nor redirects. Keep it on a fresh isolated lab. The script does not print credentials or saved alert content.

## Fresh install finding

The first blank-volume install reached the dashboard but the first accepted-format ingestion request returned HTTP 503. PostgreSQL rejected the ingest role's password. The Windows-generated CRLF secret had become part of role initialization as a trailing carriage return. The initializer now strips carriage returns when loading that secret file. The second install used the same CRLF-formatted credentials with fresh volumes. Migrations completed, authenticated health and dashboard assets worked, and the isolated webhook persisted the synthetic load. An existing database created with the mismatched password requires a role credential reset.

## Results

Docker Engine 29.4.3 ran the isolated project with fresh PostgreSQL and Redis volumes. Both authenticated dependency checks passed and the simulator stayed disabled. The API restart preserved all 768 events with zero pending. The existing Windows lab remained healthy.

The packaged `pytest -q -s -p no:cacheprovider tests/unit tests/contract tests/evaluation` run passed 63 tests. The `pytest -q -p no:cacheprovider tests/integration` run passed 18 tests against a dedicated database in the fresh project. Alembic reported no schema drift.

### Labelled detector evaluation

The expanded set contains 14 designed cases and four additional UTC correlation-boundary checks. It yielded six true positives, eight true negatives, zero false positives and zero false negatives. Fixture precision and recall were 100% and the false-positive rate was 0/8.

### Ingestion load

| Profile | HTTP requests | New / replayed | Matched / ignored | Elapsed | HTTP p50 / p95 / max |
| --- | ---: | ---: | ---: | ---: | ---: |
| Steady | 720 | 576 / 144 | 432 / 144 | 179.78 s | 33.76 / 187.71 / 1768.36 ms |
| Worker interruption | 240 | 192 / 48 | 144 / 48 | 62.01 s | 46.11 / 173.98 / 2557.93 ms |

Both client runs completed without HTTP failures. The steady queue matched the expected persisted counts on the first check, 1.45 seconds after ingestion ended. In the interruption run, bringing the worker back through Compose also started the migration dependency, so a direct restart of the isolated worker was used to shorten that wait. One event remained pending after the worker processed the rest. An authenticated replay returned that event's original ID and recovered it. The final interruption counts matched at 117.06 seconds from the start of post-ingestion verification, including the restart delay and manual replay. That extra recovery request is outside the 240-request latency sample.

All 768 unique events persisted. The database confirmed 576 incident links for matched events and 192 ignored events. Each profile linked matched events to a single incident. This baseline exposed a gap in automatic recovery for an in-flight task interrupted during worker shutdown.

## Automatic recovery after a forced worker stop

The shared Celery Redis broker configuration uses a 150-second visibility timeout. This gives bounded investigations time to finish while allowing Redis to restore an unacknowledged delivery after a forced stop. Restoration runs on the broker transport's polling cycle, so 150 seconds is the eligibility threshold. Detection processes the pending event and writes its incident link in the same transaction.

Reproduce on the isolated lab with simulation disabled:

1. Leave Redis, PostgreSQL and the API running on the isolated Compose project. Stop the worker and run `python scripts/release_load.py --seconds 30 --rate 1 --no-replays` against the API on loopback port 8081. Save the reported run ID and expected counts.
2. As the isolated database owner, start a transaction, take an exclusive lock with `LOCK TABLE event_processing IN ACCESS EXCLUSIVE MODE`, and hold it briefly while starting the worker. Wait for the worker log to show a detection task was received. While the lock is held, send SIGKILL to the isolated worker container. Release the lock and restart the worker. Keep Redis running throughout.
3. Do not replay alerts. Check the worker logs for the same task ID being received again. Query the run's events and confirm every event reaches its expected outcome, each matched event has one incident link and each ignored event has zero links.

In the isolated lab, the worker received the same Celery task ID again after restart. All 30 alerts completed with zero HTTP replays. PostgreSQL recorded 22 matched events with 22 incident links, eight ignored events with zero links, and zero pending events. The final counts first matched at 199 seconds after restart in the four-second polling check.

## Limits

The labelled cases exercise lab-rule eligibility and UTC grouping. They are designed cases, with no claim of production detection accuracy or compromise classification. The throughput check uses one client, one worker and a small synthetic payload. The measurements provide a local ingestion baseline. They do not establish a saturation point or measure concurrent model throughput.

The clean install covers new Tano containers, roles, migrations and storage on the existing host. Ollama could not allocate its CPU context buffer on the shared host. The fresh API recorded a retryable provider failure, so completed local inference remains unverified in this installation. The isolated services were stopped with their volumes retained, and the original Windows lab health check passed. Provisioning a second host, enrolling a new Windows endpoint, adopting a different Wazuh manager revision, and conducting independent security testing remain unverified.
