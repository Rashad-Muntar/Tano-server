# Tano AI — Business requirements

Baseline: supplied SRS v1.0, 23 December 2026; renamed Tano AI by project owner. This file defines WHY and WHAT is in scope; it does not authorize extra features.

## BR-01 — Problem and objective

SOC analysts spend time reviewing noisy alerts, collecting context, deciding what deserves investigation and documenting evidence. Tano AI sits above Wazuh and assists the analyst by gathering evidence, correlating events and producing an understandable assessment. It does not replace Wazuh, a SOC analyst or their authority.

Objective: demonstrate a reproducible, single-organization, lab-only system that reduces manual investigation effort while preserving traceability, deterministic controls and human accountability. The system must make incomplete evidence and uncertainty visible rather than claiming certainty.

## BR-02 — Users and accountability

| User | Needs / authority |
|---|---|
| Security analyst | Review incidents and evidence, initiate investigations, approve/reject authorized proposals, close incidents. |
| Security administrator | Configure integrations, rules, playbooks and access; no implicit unrestricted action permission. |
| Developer/operator | Deploy, monitor and troubleshoot with explicit operational permissions. |
| Auditor/reviewer | Read authorized evidence, audit and response history; no mutation. |
| Integration/worker service identity | Perform only scoped machine operations; never reuse a human credential. |

## BR-03 — Approved product outcomes

| Outcome | Business acceptance | Software trace |
|---|---|---|
| Reliable telemetry | One authentic lab alert becomes one traceable event; replay does not duplicate work. | FR-001–005 |
| Actionable incidents | Configured rules correlate events and create manageable incidents, while benign fixtures do not automatically escalate. | FR-006–008 |
| Assisted investigation | Analysts receive structured, evidence-backed findings, timeline, limitations and report rather than unsupported conclusions. | FR-009–018 |
| Accountable response | Only eligible, explicitly approved lab proposals can execute; a rejected, stale or unauthorized decision blocks execution. | FR-019–021 |
| Visibility and resilience | Review status, progress, history, errors and action outcomes; failures can be safely handled. | FR-022–024 |
| Portfolio quality | Demonstrate measured detection performance, evidence coverage and reproducible workflows on controlled data. | NFR-001–015; release acceptance |

## BR-04 — Scope boundaries

**In scope:** one Wazuh integration, canonical events, deduplication, deterministic rules and time-window correlation, incident lifecycle, evidence, LangGraph-based specialized investigation, optional configured threat enrichment and candidate ATT&CK classification, evidence-linked assessment, governed lab response, dashboard, audit, observability and lab evaluation.

**First proof of value (not the entire release):** a single authorized Wazuh event flows to a persisted incident and one bounded agent produces an evidence-linked report. The app does not need a dashboard, full enrichment, a model fleet or action execution to prove this path.

**Out of scope:** replacing SIEM/EDR/SOAR; building endpoint agents; production autonomous containment; unrestricted infrastructure access; exploitation, malware, offensive operations; guaranteed actor attribution; foundation-model training; multi-tenant SaaS, billing and enterprise SSO; Kubernetes/microservices; additional telemetry sources; notification or historical similarity features unless separately approved. Do not build a general-purpose agent platform.

## BR-05 — Success measures

Measure on labelled authorized/synthetic lab scenarios. Baseline before setting numerical targets; do not invent performance promises.

- Detection precision = TP/(TP+FP), recall = TP/(TP+FN), false-positive rate = FP/(FP+TN); report denominator, dataset and undefined values.
- Evidence coverage = supported material findings / all material findings; separately count explicit unsupported inferences and evidence gaps.
- Investigation correctness: reviewer checks claims, timeline ordering and disclosed uncertainty against fixture ground truth.
- Workflow completion rate, failure counts, recovery outcomes and elapsed ingestion/investigation time; report provider/model and test environment.
- Governance: zero unauthorized actions in the acceptance cases; test expired/rejected approval, disable switch, altered target, replay and unavailable dependencies.
- Record model calls/token usage where available and measure analyst effort or review time in a controlled demonstration if feasible. Do not present lab metrics as production guarantees.

## BR-06 — Operating constraints

Single organization, authorized isolated lab, CPU/memory-conscious development; the SRS notes an 8 GB machine may require separate Wazuh/inference hosts and optional monitoring profiles. Default to free/open-source and local inference; no paid API, subscription or cloud spend without explicit approval. Keep external enrichment optional (coverage, quota, credentials, terms may limit use).

This is an experimental portfolio project, not a certified SOC product. Real deployment requires a separate threat model, security/penetration testing, operational readiness, legal review and procedures. No production availability or accuracy SLA is defined.

## BR-07 — Demonstration

1. Use controlled authentication-event fixtures or authorized telemetry from a monitored lab host.
2. Ingest, normalize, persist and correlate into an incident.
3. Run bounded relevant agents, build the report and distinguish fact, inference, uncertainty and missing data.
4. Propose simulated account-session containment against a registered test target.
5. Show rejection or approval; only the latter may reach the restricted lab adapter; show recorded outcome and verification.
6. Repeat with benign data and an unavailable model/integration. Show no false claim of successful execution.

## BR-08 — Changes

Any new user type, workflow, source, provider, feature or response capability needs a written scope update and owner authorization. Document the reason, acceptance criteria, architectural impact and cost/safety implications before implementing. The project owner determines priorities; Codex does not invent product requirements.
