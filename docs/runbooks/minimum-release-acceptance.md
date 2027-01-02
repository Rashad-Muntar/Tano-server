# Minimum-release acceptance

Baseline from PR #15 at `478589fc498945c52a2ac1f97f7da1d36678da85`. The lab uses the enrolled Windows endpoint, Wazuh manager 4.14.12 revision rc2 in Docker, FastAPI, PostgreSQL, Redis and Celery, local Ollama `llama3.2:3b`, and the loopback analyst dashboard. The test uses a controlled Windows Application event from `TanoLab`, event ID `100`, and Wazuh rule `100100`. No credentials or raw payloads are included in this record.

All nine minimum gates passed within this Windows lab scope. See the outstanding evidence below before generalizing this result to other hosts or workloads.

## Required release gates

| Gate | Result | Evidence |
| --- | --- | --- |
| FR-001–005 authenticated ingestion, storage and replay | Pass | The raw and normalized Windows alert was stored. Authenticated replay returned HTTP 200 and the same event ID, with one stored row and one incident link. |
| FR-006–008 deterministic detection and incident lifecycle | Pass | The Windows rule matched. The PostgreSQL correlation fixture confirmed a severity-4 alert was ignored, and lifecycle tests exercised assignment, updates, closure and alert-link preservation. |
| FR-009–012, FR-015–016 and FR-018 specialized investigation and report | Pass | The saved report contains triage, log analysis, timeline correlation and risk assessment. All six checked material findings cite stored evidence. The report labels its model summary unverified and keeps facts, inferences, uncertainties and missing information separate. |
| FR-019 human approval | Pass | An independent lab analyst approved the exact simulator binding. PostgreSQL tests cover rejected, expired, mismatched, unauthorized and invalidated approvals. |
| FR-020–022 and FR-024 simulator verification, audit and recovery | Pass | Model outage recorded a visible failure. After recovery the same run completed on the same evidence. Execution replay and reconciliation returned the original receipt. PostgreSQL recorded one containment and one simulator write. The disable switch was restored. |
| FR-023 dashboard and authorization | Pass | Edge displayed the incident, linked evidence, timeline, findings, approval outcome and correlated execution audit. Contract tests cover capability enforcement. |
| BR-05 labelled evaluation and reproducibility | Pass within fixture scope | Four labelled rule cases were evaluated. See the counts and limits below. |

## Labelled detection results

| True positive | False positive | True negative | False negative | Precision | Recall | False-positive rate |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 2 | 0 | 2 | 0 | 2/2 | 2/2 | 0/2 |

The two positive fixtures use rule `100100` at severities 5 and 8. The two negative fixtures use severity 4 and a different rule. These are designed detector cases for rule eligibility. They provide no estimate for a representative Windows workload or for detection of compromise. The benign integration case verifies that an ignored event does not open an incident.

## Reproduce

Start with the [Wazuh ingestion](wazuh-ingestion.md), [investigation](wazuh-triage.md), [dashboard](analyst-dashboard.md), [approval](lab-approvals.md), and [workflow recovery](workflow-recovery.md) runbooks. Use two independent lab analysts for requesting and approving. For a model-unavailable test, use a local Compose override that sets only the worker's `TANO_OLLAMA_URL` to an empty string, then restore the normal worker before retrying. Enable simulation only for the approved test and restore the disable switch afterward.

Run these checks from the repository root with the existing lab configuration and dedicated `tano_test` database.

```powershell
docker compose config -q
docker compose build api
docker compose run --rm --no-deps -e TANO_DATABASE_URL_FILE= migrate .venv/bin/python -m pytest -q -s -p no:cacheprovider tests/unit tests/contract tests/evaluation
docker compose run --rm --no-deps -e TANO_RUN_POSTGRES_TEST=1 migrate .venv/bin/python -m pytest -q -p no:cacheprovider tests/integration
```

The Docker build and Compose validation passed. Unit, contract, and evaluation suites passed 62 tests. PostgreSQL integration passed 18 tests. Alembic reported no schema drift.

The acceptance run mounted the new evaluation directory read-only into the baseline image. The command above includes it automatically after building this branch.

## Follow-up

The [remaining release checks](remaining-release-checks.md) record the expanded labelled cases, isolated clean install, sustained load, and threat-model review. The list below records the gaps at the original acceptance run.

## Still missing

- A larger, independently labelled corpus with varied benign and suspicious activity and multiple endpoint configurations. This run used one live Windows endpoint and a four-case designed baseline.
- The installed manager identifies its revision as rc2. Confirm the intended Wazuh build and rerun the acceptance checks against it if the release uses a different revision.
- A clean-room installation on a second host, sustained load and recovery measurements, and a release threat-model review. The tests used an existing enrolled Windows lab and existing PostgreSQL volumes.
- FR-013 identity investigation, FR-014 threat enrichment, FR-017 ATT&CK mapping, FR-025 notifications and FR-026 historical retrieval remain deferred under the SRS priorities.
