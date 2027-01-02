# Windows lab threat-model review

Scope is the single-host Tano lab at the PR #16 baseline. This is a design, configuration and defensive-test review. Production deployment and independent penetration testing are outside this review. The review follows OWASP's four-question approach. [OWASP Threat Modeling Project](https://owasp.org/www-project-threat-modeling/)

## Assets and trust boundaries

| Boundary | Data and authority |
| --- | --- |
| Windows agent to Wazuh manager | Authorized Application-channel telemetry and lab enrollment. Telemetry remains untrusted input. |
| Wazuh to FastAPI | The private webhook network carries bounded alert JSON under a dedicated service bearer token. |
| Browser to FastAPI | Loopback serves the dashboard and API. Analysts authenticate separately and have explicit capabilities. |
| API and Celery to PostgreSQL and Redis | Service roles persist raw events, normalized evidence, workflow state, approvals and audit. Broker messages carry IDs. |
| Worker to Ollama | The worker sends a bounded selection of normalized evidence to the configured local HTTP endpoint and receives typed findings. |
| Playbook service to simulator | The registered synthetic session is the only target. The authenticated human decision binds the action, target and conditions. |

## Threats, controls and residual risk

| Threat | Current control and evidence | Residual risk |
| --- | --- | --- |
| Forged or repeated alerts | Separate bearer identity, schema and request-size limits, immutable raw storage and transactional deduplication. Contract tests cover denial and replay. The mixed load checks stored identity and incident-link counts. | A stolen Wazuh token could submit in-scope telemetry. Keep secrets local and rotate them after suspected disclosure. |
| Unauthorized analyst access or action | Capability checks are enforced by the API. The integration suite covers cross-role denial, self-approval, expiry, changed bindings and disabled execution. | Access is capability-wide within one organization. The lab has no tenant isolation or enterprise identity lifecycle. |
| Untrusted telemetry influencing inference | Scoped evidence snapshots, local endpoint allowlist, bounded model calls, typed results and reference checks. The report labels model conclusions and missing context. | A valid citation can accompany an incorrect inference. Analysts must judge whether the evidence supports the conclusion. |
| Duplicate or uncertain simulated effect | Separate human approval, transactionally coupled simulator result and receipt, and independent verification. Recovery tests confirm reconciliation preserves the effect and holds an ambiguous receipt. | The guarantees depend on the local simulator transaction. A future external adapter would require a distinct idempotency and reconciliation review. |
| Disclosure of credentials or raw evidence | Compose secret files, distinct database roles, authenticated dashboard reads, minimized prompts and structured audit fields. Database tests cover raw-data boundaries and the audit contract. | The host, Docker operator and database owner are trusted. Host-level secret access, retention, backup handling and credential rotation need operational review before broader deployment. |
| Audit alteration or loss | Application roles have limited audit grants and action records tie identities to outcomes. PostgreSQL commits the effect and its audit with the receipt. | A privileged database owner can alter local records. External tamper-evident retention and restore exercises remain unverified. |
| Lab service exposure or exhaustion | The configured host binding is loopback. The database and broker are on internal Compose networks. The bounded load and worker-interruption checks exercise basic recovery. | Same-host processes remain in scope for local access, and sustained saturation and multi-host exposure remain unverified. The dashboard health check can succeed while the ingest database role is unusable, as the first fresh-install attempt demonstrated. Keep a write-path smoke check in the release gate. Review a network and transport security design before expanding beyond this host. [Docker port publishing documentation](https://docs.docker.com/engine/network/port-publishing/) |

## Review outcome

The design remains suitable for the authorized synthetic single-host lab, subject to the acceptance evidence and residual risks above. A second-host installation, network exposure review, independent security testing, and backup/restore validation remain open for a broader release. Optional external integrations and real response adapters require a separate review.
