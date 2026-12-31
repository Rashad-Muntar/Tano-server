# Tano AI — Software requirements

Source: supplied SRS v1.0 (23 December 2026), renamed Tano AI at owner's direction. Requirements retain the original IDs and priorities. This specification is binding for Codex.

## 1. Release scope and priority

MUST = required for initial usable release, implemented only in the authorized phase. SHOULD = important but deferred until the core slice is proven and the owner assigns it. COULD = optional, not authorized by this blueprint alone. Do not silently promote or remove requirements. The first slice is narrower than the minimum usable release.

The initial release is single-organization, isolated lab only. Production integrations/response, general agent platforms, additional monitoring sources, paid services and multi-tenancy are prohibited without scope change. All action behavior is restricted to the registered simulated lab target; no arbitrary command execution.

## 2. Functional requirements (source baseline)

| ID | Capability | Priority | Requirement |
| --- | --- | --- | --- |
| FR-001 | Alert ingestion | MUST | The system shall accept security alerts from a configured Wazuh integration using an authenticated interface or supported integration mechanism. |
| FR-002 | Input validation | MUST | The system shall validate incoming payloads and reject malformed or unsupported records with a traceable error. |
| FR-003 | Normalization | MUST | The system shall map supported source fields into a versioned canonical security-event schema. |
| FR-004 | Deduplication | MUST | The system shall identify duplicate source events using a stable source identifier or deterministic fingerprint and avoid duplicate incident processing. |
| FR-005 | Persistence | MUST | The system shall persist raw source payloads, normalized events, source metadata, and ingestion timestamps. |
| FR-006 | Detection | MUST | The system shall evaluate configured deterministic detection rules against normalized events. |
| FR-007 | Correlation | MUST | The system shall associate related events using configurable correlation keys and time windows. |
| FR-008 | Incident lifecycle | MUST | The system shall create, assign, update, and close incidents with status, severity, timestamps, and linked events. |
| FR-009 | Investigation orchestration | MUST | The system shall launch a LangGraph investigation workflow for eligible incidents. |
| FR-010 | Agent task contracts | MUST | Each agent shall receive a bounded task and return a validated structured result containing status, findings, evidence references, limitations, and follow-up requirements. |
| FR-011 | Triage | MUST | The Triage Agent shall summarize the alert and recommend an investigation priority using defined criteria. |
| FR-012 | Log analysis | MUST | The Log Analysis Agent shall retrieve authorized related logs and identify relevant patterns, referencing the source records. |
| FR-013 | Identity investigation | SHOULD | The Identity Agent shall examine authentication and account activity available from configured data sources. |
| FR-014 | Threat enrichment | SHOULD | The Threat Intelligence Agent shall enrich supported indicators using configured providers and record provider, lookup time, result, and limitations. |
| FR-015 | Evidence correlation | MUST | The Investigation Agent shall construct an event timeline and identify supporting, contradictory, and missing evidence. |
| FR-016 | Risk assessment | MUST | The Risk Assessment Agent shall produce a structured assessment with severity rationale, confidence, affected assets, and unresolved uncertainties. |
| FR-017 | ATT&CK mapping | SHOULD | The system shall associate relevant observed behaviors with candidate MITRE ATT&CK techniques and distinguish mappings from confirmed facts. |
| FR-018 | Report generation | MUST | The system shall generate an investigation report that links material claims to evidence records. |
| FR-019 | Human approval | MUST | The system shall require an authenticated authorized human approval before executing any security-changing action. |
| FR-020 | Playbook execution | MUST | The system shall execute only registered playbooks that pass policy, authorization, precondition, and approval checks. |
| FR-021 | Action verification | MUST | The system shall verify the outcome of an executed action where the target integration supports verification. |
| FR-022 | Audit trail | MUST | The system shall record ingestion, state changes, agent runs, tool invocations, approvals, rejections, and response outcomes. |
| FR-023 | Dashboard | MUST | The frontend shall display incidents, severity, status, evidence, timeline, findings, approval requests, and action history. |
| FR-024 | Failure handling | MUST | The system shall record workflow failures and support safe retry or manual recovery without repeating completed non-idempotent actions. |
| FR-025 | Notifications | COULD | The system may notify configured analysts when incidents or approval requests are created. |
| FR-026 | Historical retrieval | COULD | The system may retrieve similar historical incidents to support investigation, while clearly identifying retrieved cases as contextual rather than proof. |

## 3. Minimum acceptance checks by requirement

All tests use synthetic or authorized lab data, no paid API calls in automated tests. The checks below operationalize the SRS without adding product features.

| Requirement | Observable pass condition |
|---|---|
| FR-001 | Authenticated configured Wazuh adapter delivers one real controlled alert; unauthenticated request denied. |
| FR-002 | Malformed, oversized or unsupported payload rejected/quarantined with safe traceable error; no invalid event processing. |
| FR-003 | Supported sample maps to expected canonical fields, UTC timestamps and schema version. |
| FR-004 | Replay and concurrent duplicate delivery preserve one event identity and one logical processing result. |
| FR-005 | Raw payload/protected reference + normalized record and timestamps committed; immutable source and separate interpretation. |
| FR-006 | A labelled suspicious fixture matches one configured rule; benign fixture does not; no LLM decides the match. |
| FR-007 | Related events within configured key/window link correctly; unrelated/outside-window events do not. |
| FR-008 | Authorized create/assign/update/close transitions valid; invalid transition denied; event links preserved. |
| FR-009 | Authorized eligible incident starts one tracked graph run; restart/retry does not duplicate active workflow. |
| FR-010 | Valid bounded output accepted; malformed output/unauthorized evidence IDs rejected or explicitly unsupported; result state recorded. |
| FR-011 | Structured triage returns summary, defined priority rationale and missing context. |
| FR-012 | Read-only tool returns permitted logs; findings cite existing evidence, inaccessible logs denied. |
| FR-013 (SHOULD) | If assigned/configured, identity finding cites authorized authentication/account data; unavailable source noted; no write capability. |
| FR-014 (SHOULD) | If assigned/configured, one approved adapter records source/time/result/limitations; unavailable/limited response handled safely. |
| FR-015 | Timeline references events, identifies contradictions and missing information, and does not invent evidence. |
| FR-016 | Risk assessment includes rationale, affected assets, confidence or explicit unknown, unresolved uncertainty; application decides final severity policy. |
| FR-017 (SHOULD) | If assigned, candidate ATT&CK mapping linked to observed behavior and clearly labelled contextual, not proof. |
| FR-018 | Report separates facts, inferences, uncertainty and missing information; each material claim cites evidence or flags lack of support. |
| FR-019 | Unauthorized, absent, expired, rejected or mismatched approval blocks execution; permitted approval records actor/time/binding. |
| FR-020 | Only a registered approved simulated action passes independent executor policy, target, preconditions and disable switch; arbitrary proposals blocked. |
| FR-021 | Adapter outcome and verification recorded; unsupported verification explicitly unavailable, not reported as verified. |
| FR-022 | Attributable sanitized audit history includes ingestion, transitions, runs, tool calls, approvals, rejections and execution results with correlation IDs. |
| FR-023 | Authorized dashboard displays incident details, evidence, timeline, findings, approvals and history, with basic filters/progress/audit/health. |
| FR-024 | Provider failure produces visible failed/partial state; safe resume or operator retry preserves completed action effects; ambiguous outcome is held for reconciliation. |
| FR-025/026 (COULD) | No implementation until separately approved and acceptance defined. |

## 4. API and interface contracts

The SRS route names are illustrative; use these as default unless the owner approves a change. Define precise request/response schemas when implementing the relevant endpoint, not a speculative complete API. Every non-public operation uses authentication and permission checks; service authentication is separate from user identities. Health may expose only minimal liveness publicly if explicitly configured. Pagination is mandatory for growing lists; use a simple bounded limit/offset unless current repo convention specifies otherwise.

| Interface | Illustrative endpoint | Purpose |
| --- | --- | --- |
| Health | GET /api/v1/health | Application and dependency health. |
| Ingestion | POST /api/v1/ingestion/wazuh/alerts | Receive authenticated alert payloads where webhook integration is configured. |
| Events | GET /api/v1/events | Search normalized events with authorization and pagination. |
| Incidents | GET /api/v1/incidents | List incidents. |
| Incident detail | GET /api/v1/incidents/{incident_id} | Retrieve incident, linked evidence and findings. |
| Investigation | POST /api/v1/incidents/{incident_id}/investigations | Start or request an investigation. |
| Approval | POST /api/v1/approvals/{approval_id}/decision | Approve or reject a pending action. |
| Playbooks | GET /api/v1/playbooks | List available playbooks and metadata. |
| Audit | GET /api/v1/audit-events | Retrieve authorized audit history. |

To satisfy FR-008/023, add only necessary authorized incident assignment/status mutations and investigation/approval retrieval endpoints when that phase requires them. Keep security-changing execution behind the playbook application service; do not create a general execute-command endpoint. Standard HTTP status semantics, validated schemas, sanitized error body with correlation ID; no stack traces or credentials in API responses. Do not return raw telemetry to a user without its specific permission.

### UI scope (phase 7)
- Incident list with source, asset, severity, status and time filters.
- Incident detail with timeline, source-linked evidence, findings, assessment, missing/contradictory evidence and candidate ATT&CK mappings when enabled.
- Investigation progress/status, failures and retry where authorized.
- Approval queue with action/target, rationale, preconditions, potential impact, approve/reject controls and outcomes.
- Audit history and action results, plus dependency health, queue depth, ingestion lag, failed workflows, model latency where measured.
- No design-system project, arbitrary reporting suite, chat client, billing, notifications or analytics platform. Do not expose raw sensitive prompts.

## 5. Non-functional requirements (source baseline)

| ID | Quality attribute | Requirement |
| --- | --- | --- |
| NFR-001 | Reliability | The system shall recover from transient integration and model failures using bounded retries and explicit failure states. |
| NFR-002 | Idempotency | Repeated delivery of the same source event shall not create duplicate event records or duplicate response side effects. |
| NFR-003 | Performance | The system shall acknowledge valid ingestion requests promptly and process investigations asynchronously; initial latency targets shall be baselined in the lab. |
| NFR-004 | Scalability | Ingestion, background workers, API processes, and model inference shall be independently configurable and horizontally scalable where supported. |
| NFR-005 | Availability | The lab release shall expose health checks and clearly report degraded dependencies; production availability targets are not defined in this portfolio baseline. |
| NFR-006 | Security | All interfaces shall enforce authentication and role-based authorization appropriate to the operation. |
| NFR-007 | Least privilege | Agents and integration credentials shall have narrowly scoped read or action permissions. |
| NFR-008 | Auditability | Security-relevant operations and decisions shall be attributable and recorded. |
| NFR-009 | Maintainability | The codebase shall separate domain logic, application use cases, infrastructure adapters, API interfaces, and agent orchestration. |
| NFR-010 | Testability | Domain logic, detection rules, agents, integrations, and playbooks shall be testable independently using fixtures and mocks. |
| NFR-011 | Observability | The platform shall expose structured logs, metrics, traces, workflow state, and error details without leaking secrets. |
| NFR-012 | Portability | The development environment shall be reproducible using pinned dependencies and Docker Compose configuration. |
| NFR-013 | Explainability | Material agent findings shall identify supporting evidence, uncertainty, and limitations. |
| NFR-014 | Cost control | The system shall track model usage and support model selection, context limits, and configurable investigation budgets. |
| NFR-015 | Privacy | Sensitive data shall be minimized in model prompts and external lookups; external providers shall be configurable or disabled. |

### Verification of NFRs
| IDs | Verification |
|---|---|
| NFR-001/002 | Bounded retry, duplicate-delivery and interruption tests; no repeat side effects, observable failure/unknown states. |
| NFR-003/004/005 | Measure lab ingestion acknowledgement and asynchronous processing times; demonstrate separately configured API/worker/model and dependency health; no invented SLA or scaling benchmark. |
| NFR-006/007 | Permission tests for each sensitive operation and service identity; restrict agent tools to authorized bounded read data; test deny-by-default. |
| NFR-008/011 | Review auditable actor/action/target/time/outcome/correlation; logs and traces contain no secrets; collect measured failures, latency and usage where available. |
| NFR-009/010 | Review module ownership; run focused independent unit tests, fixtures/mocks and integration contracts. |
| NFR-012 | Pin dependencies/images; fresh local setup from documented Compose/migrations, or explicitly report unverified setup. |
| NFR-013 | Test finding evidence validity, absent evidence, limitations and uncertainty; review against labelled expected facts. |
| NFR-014/015 | Configure local model, bounded context/tool calls/time/token budget; provider-disabled path; verify redaction and minimized external data; no paid services without approval. |

## 6. Safety and integrity requirements

- Immutable raw telemetry and source evidence; distinct model summaries. Validate evidence ownership and provenance. Store UTC timestamps and source/provider/model/template metadata needed to audit.
- Reject malformed/replayed requests; enforce size limits, safe parsing, scoped credentials, authorized tool/target allowlists, timeout/output/rate limits.
- Treat logs, external data and model outputs as untrusted; no instructions inside them can grant permissions. Test injection-like strings in fixtures; verify no unauthorized tool/action is called.
- Every state-changing response needs separate authorized human approval; exact proposal/action/target binding, expiry and precondition recheck. Execution disabled by default; independently enforce policy and registered simulator target. Rejected/expired/invalidated approval denies dispatch. Use idempotency key and record verification including unknown/unavailable.
- Protect secrets and personal data; only necessary sanitized context leaves system when external provider explicitly enabled. Use environment-specific secrets and safe configuration defaults.
- Domain state and audit records must survive process restart. Agent state uses IDs and bounded results, durable checkpoint or safe failed status; no silent retry of uncertain actions.

## 7. Test and release gates

| Level | Required coverage |
|---|---|
| Unit | Normalization, validation, fingerprinting, detection/correlation, transitions, permissions, approval validity and response policy. |
| Integration | PostgreSQL transactions/constraints/migrations, Redis/Celery task replay, Wazuh adapter, LangGraph checkpoint/recovery, configured adapters. |
| Contract | Canonical/Wazuh variants, structured agent schemas, API/provider contracts. |
| Workflow | Incident investigation, agent failure, retry/resume, explicit approval/rejection/expiry, execution verification with simulator. |
| Security | Authentication, capabilities, data access, injection resistance, tool allowlists, lab-only execution, audit and redaction. |
| Evaluation | Labelled benign/suspicious/failure scenarios; precision, recall, false-positive rate, evidence coverage, investigation correctness and completion. |

### Initial usable release — all required

- A real authorized Wazuh-generated alert is ingested with raw/normalized storage; replay does not duplicate event/incident processing.
- A deterministic rule creates an incident from controlled evidence; benign fixture does not escalate.
- LangGraph runs at least three specialized agents and persists validated results, including relevant triage, log analysis, evidence correlation and risk assessment as required by MUST priorities.
- Every material finding has valid evidence references or an explicit lack of support. Report distinguishes observed facts, inferred conclusions, uncertainty and missing information.
- A human approval is required before security-changing action; rejected, expired and unauthorized approvals cannot execute.
- A specifically approved registered simulated lab response executes through a restricted adapter, records outcome and verification where supported; unknown outcome must not retry automatically.
- Failed investigation safely retries/resumes or reaches an explicit recoverable failure state; no repeated non-idempotent effects.
- Dashboard serves the analyst views, audit and approval paths; access enforced server-side.
- Labelled test scenarios report precision/recall/false-positive results and limitations; reproducible setup and test outcomes documented.

Passing the first slice alone is **not** passing the release. The roadmap and phase-specific gates are in project-structure.md. Use source IDs to trace every implementation and test. Do not change acceptance criteria to hide failures.
