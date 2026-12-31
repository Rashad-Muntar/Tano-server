# Tano AI — System architecture

Baseline architecture from SRS v1.0 (renamed Tano AI). Binding decisions; do not replace technologies or add infrastructure without owner approval.

## 1. Logical architecture

```mermaid
flowchart TD
    W[Wazuh - authorized lab] --> I[FastAPI ingestion / validation]
    I --> DB[(PostgreSQL)]
    I --> Q[Redis / Celery]
    Q --> D[Deterministic detection and correlation]
    D --> C[Incidents and evidence]
    C --> DB
    C --> G[LangGraph investigation]
    G --> A[Bounded investigation agents]
    A --> L[Ollama local model]
    A --> E[Authorized read-only tools / optional enrichment]
    G --> R[Evidence-linked report]
    R --> DB
    R --> P[Response proposal]
    P --> H[Authorized human approval]
    H --> X[Policy-controlled executor]
    X --> T[Registered simulated lab target]
    X --> DB
    UI[React / TypeScript dashboard] --> API[FastAPI application APIs]
    API --> DB
    API --> H
    API --> G
```

Logical components share one codebase; arrows do not mean microservices. API and worker are separate processes of the same monolith. PostgreSQL is the system of record; Redis is not authoritative. Auditing and observability span each boundary. Only approved response service accesses action adapters. Model and agents cannot write incident records directly.

## 2. Binding ADRs

| ID | Decision | Consequence / rationale |
|---|---|---|
| ADR-001 | Python modular monolith | Explicit ownership; no distributed service decomposition or event bus. |
| ADR-002 | FastAPI + Pydantic | Typed input/output validation; thin routes. |
| ADR-003 | LangGraph | Explicit bounded state, branching and checkpoints; no unconstrained autonomous loops. |
| ADR-004 | Wazuh first | Integrate monitoring alerts, do not build a SIEM or endpoint agent. |
| ADR-005 | PostgreSQL | Relational integrity, transactions, migrations; pgvector deferred. |
| ADR-006 | Redis + Celery | Asynchronous processing; idempotent tasks, bounded retry, separate worker. |
| ADR-007 | LLMs assist; code controls | Model output is an untrusted proposal; deterministic code owns policy and side effects. |
| ADR-008 | Ollama local; optional hosted adapter | Local default; hosted disabled unless approved; bound data and cost. |
| ADR-009 | Explicit human approval | No security-changing action may bypass independent validation. |
| ADR-010 | React + TypeScript | Simple analyst interface, no speculative frontend platform. |
| ADR-011 | Langfuse; Prometheus/Grafana | Staged optional deployments; structured logs/health first; protect sensitive traces. |
| ADR-012 | Docker Compose | Repeatable lab, no production orchestration. |
| ADR-013 | Separate evidence from model output | Immutable source records, findings refer to evidence IDs. |
| ADR-014 | No arbitrary agent execution | Narrow typed tools, authorization, allowlists and limits. |

Use Python 3.12+ compatible pinned versions, SQLAlchemy/Alembic for persistence/migrations (concrete implementation choice aligned with SRS layout), Pydantic schemas, pytest; pin the versions when setting up. No new package/framework merely to wrap an existing one.

## 3. Responsibilities and dependencies

| Module | Owns | Must not do |
|---|---|---|
| ingestion | Wazuh adapter, canonical events, immutable raw reference, deduplication | Incident decisions, inference |
| detection | Deterministic rules, keys/windows, correlation result | LLM-driven detection decisions |
| incidents | Incident state/severity policy, event links, evidence and ownership | Direct model inference |
| investigation | Investigation records, runs/findings, report assembly, start/resume/retry use cases | Duplicate incident rules or response execution |
| agents | Specialized prompts and bounded structured reasoning | Direct database writes, arbitrary tools or independent side effects |
| orchestration | LangGraph state, nodes, checkpoint/routing and run coordination | Own incidents, approvals or authorization rules |
| threat_intelligence | Configured provider adapters and provenance | Treat reputation as conclusive proof |
| playbooks | Registered proposals, approval, policy, executor, verification | Arbitrary or unapproved action |
| audit | Security-relevant attributable append-only history through application interface | Rewrite past records |
| observability | Health, metrics, safe logs/traces | Raw secrets/prompts or business rules |
| shared infrastructure | DB/session/config, security primitives, broker, model adapters | Domain rules |

API → application → domain. Application may call explicit interfaces; infrastructure implements adapters and depends on contracts, not the reverse. Bootstrap wires dependencies and registers actual routes/tasks. Cross-module use application interfaces; do not import other modules' internal ORM models or repositories. Keep agent tools read-only and scoped to the investigation's authorized incident. Audit via explicit service, not a generic hidden event framework.

## 4. Event and incident flow

1. Authenticate the Wazuh integration, validate supported schema and payload size; reject/quarantine unsupported records with correlation ID.
2. Normalize deterministically; use UTC source/ingestion timestamps; store source payload/reference and canonical event in the same transactional boundary. Stable source ID or fingerprint has a DB uniqueness constraint scoped to source; duplicate delivery returns existing identity.
3. Enqueue committed event processing; queue failure must be visible and recoverable (a minimal persisted processing state and operator retry is sufficient initially; no speculative outbox platform). Worker rechecks event state and applies rule/correlation policy.
4. Create/link incident transactionally using unique event links and protected correlation updates; concurrent replay cannot duplicate incident processing. Do not edit original events.
5. Start an eligible investigation through an authorized use case; persist workflow ID, status and checkpoint reference. Prevent duplicate active runs caused by retry. Do not acknowledge successful processing before committed state exists.
6. Agents read bounded context, return validated structured results; persist runs and findings independently. Unknown evidence IDs are rejected or marked unsupported, never fabricated.
7. Aggregate report from validated findings and evidence, record uncertainty and missing evidence. Final severity remains deterministic/configurable and analyst-reviewable.
8. If proposal enabled and applicable, create pending approval. Rejection/expiry is a terminal no-action path; analysis can complete without containment.

## 5. LangGraph investigation workflow

First slice: triage → persist structured result → report. Grow only by phase.

Release graph (identity and enrichment conditional on configuration and assigned scope):
```mermaid
flowchart TD
    S[Start / load authorized incident] --> T[Triage]
    T --> L[Log analysis]
    L --> I[Identity - if enabled]
    I --> E[Threat intelligence - if enabled]
    E --> C[Evidence correlation / timeline]
    C --> R[Risk assessment]
    R --> P[Persist report]
    P --> Q{Eligible lab response requested?}
    Q -->|No| F[Complete]
    Q -->|Yes| A[Response agent proposes]
    A --> H[Persist proposal / pause for human decision]
    H -->|Rejected / expired| F
    H -->|Approved| X[Policy-controlled executor]
    X --> V[Record result / verification]
    V --> F
```
Sequential by default; parallel branches only after measured need. Explicit failure/partial paths for unavailable data, invalid model outputs, timeouts and dependency failure. Bounded retry only for safe transient failures; checkpoint or mark failed so restart is safe. Keep persisted agent results and side-effect state distinct from graph state.

**State:** incident_id, correlation_id, triggering_event_ids, bounded asset_context, investigation_status, triage_result, log_analysis_result, identity_result, threat_intelligence_result, evidence_ids, event_timeline, contradictions, missing_information, risk_assessment, proposed_playbook, approval_status, response_result, errors, started_at, updated_at. Store IDs, summaries and bounded typed results, not raw logs or secrets. Use only fields needed by current phase; persist checkpoint identity durably before promising recovery.

| Agent | Allowed output |
|---|---|
| Triage | Summary, recommended priority and context gaps; no actions. |
| Log analysis | Read-only evidence references and relevant patterns. |
| Identity | Authorized account/authentication event findings; no account mutations. |
| Threat intelligence | Configured and allowed indicator enrichment with source/time/limitations. |
| Investigation | Timeline, supporting/contradictory/missing evidence. |
| Risk assessment | Proposed severity and rationale, affected assets, confidence and uncertainty. |
| Response | Eligible playbook proposal only; no direct execution tools. |

Agent result contract: agent name, task/run identity, status (completed/partial/failed), findings, limitations, errors, duration; each finding has type, summary, evidence IDs, optional confidence in [0,1], limitations, follow-up flag. Validate structured results with Pydantic and reference authorization/existence in application code. Confidence is not a calibrated probability absent evaluation. Use typed values, no mutable default collections.

## 6. Response safety and state

Default response execution disabled. Implement one simulated lab playbook only after owner selects it and its target/verification contract. Do not give a model access to shell commands, live network controls, user credential changes or arbitrary URLs.

Proposal records action ID/type, registered target ID, canonical parameters, rationale, expected impact, precondition snapshot/version and requester. Approval is a separate authenticated, authorized decision with exact proposal binding, timestamp, expiry and approver. A change to action, target, parameters or required preconditions invalidates approval. Pending, approved, rejected, expired, invalidated are explicit states; do not infer approval from chat/model text.

Executor independently enforces disable switch, actor/capability, registration, policy, target allowlist, exact approval binding, expiry and current preconditions. Atomically reserve a unique action idempotency key before invocation. Record execution status (pending/running/succeeded/failed/unknown), correlation ID and verification outcome (verified/failed/unavailable). If outcome is ambiguous do not re-execute; flag for manual reconciliation. Denial and failure are audited. Only the simulator/authorized restricted adapter receives the validated plan.

## 7. Logical data and provenance

| Entity | Key data / constraints |
|---|---|
| SecurityEvent | ID, source, source_event_id/fingerprint unique per source, event_type, event/ingestion time, asset_id, severity, normalized_fields, schema_version, raw_payload_reference. |
| Incident | ID, title, description, status, severity, timestamps, owner, correlation_key. |
| IncidentEvent | Incident ID/event ID unique pair, relationship. |
| Evidence | Incident ID, source record ID/type, observed value, provenance, collection time, integrity metadata. |
| Investigation | Incident ID, workflow ID, run status, start/end, failure details. |
| AgentRun | Investigation ID, agent, model/provider/template version, status, input/output references, token usage, latency, errors. |
| AgentFinding | Run ID, type, summary, confidence, evidence IDs, limitations, follow-up. |
| Approval | Proposal, target, binding, requester, authorized approver, decision/time/expiry, rationale. |
| ResponseAction | Playbook, approval ID, unique idempotency key, execution/verification status and result. |
| AuditEvent | Actor, action, resource, UTC timestamp, correlation ID, outcome, sanitized metadata. |
| Asset | ID, hostname/type, environment, owner, criticality, monitoring status; lab registration explicit. |

Use FK/unique constraints and migrations. No vector store or separate search service. Protect raw events; store source/normalized views separately, and persist source evidence separately from interpretations. Retention configurable prior to any organizational deployment; use synthetic/authorized lab data initially. Do not design a generalized retention engine now.

## 8. Deployment and security

Minimal Compose: API, worker, PostgreSQL (persistent volume), Redis; add frontend in UI phase. Wazuh on an authorized separate lab host when RAM requires; Ollama on host or approved inference host. Do not assume all services fit 8 GB. Langfuse/Prometheus/Grafana optional profiles after core is stable. Separate dev/test/demo credentials and non-root containers where practical; restrict network and scope secrets; health reports degraded dependencies without disclosing secrets. Configuration validated at startup; no raw prompts in traces. Bounded retries, timeouts, limits and safe parsing at external boundaries.

## 9. Open decisions (do not invent)

Owner must select/confirm exact Wazuh version/deployment and one delivery mode (recommend authenticated ingestion endpoint), supported alert categories/canonical fields and rule/window, identity data source, optional first threat-intelligence provider, local model and measured latency/budget, authentication mechanism, lab playbook and verification behavior. Recommendations are not approval. Implement only the narrow choice when phase requires it; do not build all alternatives. Record schema/contract details adjacent to the relevant implementation once chosen. Consult official current docs before integrating a selected tool.
