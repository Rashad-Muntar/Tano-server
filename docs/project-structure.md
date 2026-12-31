# Tano AI — Project structure

Repository: `tano-ai`. Python package: `tano`. Product name: Tano AI. This is the SRS structure adapted to the renamed project and staged delivery.

## 1. Approved repository layout

This is the **target layout, not a scaffold to generate now**. Create a file/folder only when a current approved requirement needs its content.

```text
tano-ai/
├── AGENTS.md
├── README.md
├── pyproject.toml
├── .env.example
├── .gitignore
├── docker-compose.yml
├── alembic.ini
├── alembic/                           # migrations, when DB is introduced
├── docs/
│   ├── business-requirements.md
│   ├── software-requirements.md
│   ├── system-architecture.md
│   ├── project-structure.md
│   ├── architecture/                 # approved ADR amendments, only as needed
│   ├── runbooks/                     # actual lab/recovery procedures
│   └── threat-model/                 # documented threat assessment
├── src/
│   └── tano/
│       ├── __init__.py
│       ├── main.py                   # app creation/entry point
│       ├── bootstrap.py              # explicit composition and registration
│       ├── modules/
│       │   ├── ingestion/
│       │   ├── detection/
│       │   ├── incidents/
│       │   ├── investigation/
│       │   ├── agents/
│       │   │   ├── shared/            # actual common contracts/prompts/tools/policies
│       │   │   ├── triage/
│       │   │   ├── log_analysis/
│       │   │   ├── identity/
│       │   │   ├── threat_intelligence/
│       │   │   ├── investigation/
│       │   │   ├── risk_assessment/
│       │   │   └── response/
│       │   ├── orchestration/
│       │   │   ├── graphs/
│       │   │   ├── state/
│       │   │   ├── checkpoints/
│       │   │   └── workflows/         # only if coordination needs it
│       │   ├── threat_intelligence/
│       │   ├── playbooks/
│       │   ├── audit/
│       │   └── observability/
│       └── infrastructure/
│           ├── database/             # base.py, session.py; migrations wired here
│           ├── messaging/            # Celery configuration
│           ├── llm/                  # bounded Ollama client/provider; optional router
│           ├── security/             # shared authentication/authorization primitives
│           └── config/               # validated settings
├── frontend/                         # phase 7
│   ├── package.json
│   └── src/
│       ├── app/
│       ├── features/
│       │   ├── incidents/
│       │   ├── investigations/
│       │   ├── approvals/
│       │   ├── evidence/
│       │   └── audit/
│       ├── components/
│       ├── services/
│       └── types/
├── tests/
│   ├── unit/
│   ├── integration/
│   ├── contract/
│   ├── evaluation/
│   └── fixtures/
├── docker/
│   ├── app/
│   ├── wazuh/
│   └── lab/
└── scripts/                          # reproducible, authorized lab/test helpers only
```

For domain modules (ingestion, detection, incidents, investigation, threat_intelligence, playbooks), use only needed layers:

```text
example-module/
├── api/                  # routes.py, schemas.py when exposing an API
├── application/          # use case/service functions + explicit contracts
├── domain/               # entities, business rules and policies
├── infrastructure/       # models/repository, external adapters when owned
└── module.py             # explicit registration if required
```

Do not create an API for internal-only modules. Audit and observability may start as single-purpose modules; avoid unnecessary layers. Python packages contain required __init__.py files. Prefer locally owned persistence models and shared SQLAlchemy Base/session; bootstrap or migration environment imports registered models. A centralized model directory is unnecessary unless existing code requires it.

## 2. Ownership rules

- `main.py`: app entrypoint, lifespan/health wiring only. `bootstrap.py`: compose dependencies and register real routers/tasks; no custom dependency injection framework.
- `api/`: HTTP routing, schema validation, auth dependencies, translating errors; no SQL or prompt construction.
- `application/`: use cases, authorization, unit-of-work/transaction boundaries, cross-module coordination.
- `domain/`: plain business entities, enums, policies/rules; no FastAPI, SDKs or ORM session access.
- `infrastructure/`: persistence implementation, typed external clients, queue adapters. No business authority.
- `agents/`: prompts, task implementation, structured contracts and scoped read tools; no direct action adapters or domain mutations.
- `orchestration/`: graph, state, checkpoint integration, routing; delegate business logic.
- `tests/`: mirror module ownership where useful; test behavior and boundary contracts rather than implementation trivia. Real provider fixtures must be synthetic/redacted.

No global utils dump, catch-all service, shared business models duplicated across layers, event sourcing, plugin framework, placeholder modules, repository base class hierarchy, or new runtime service without owner authorization. A file may be split when actual complexity warrants it, not based on a predicted future.

## 3. Phase gates

Use SRS sequence; these are delivery gates, NOT deadlines. Confirm with owner before moving on. Security and relevant tests begin in each phase, not only phase 8.

| Phase | Build only | Exit demonstration |
|---|---|---|
| 1. Security lab | Authorized Wazuh deployment, monitored lab host, controlled telemetry, inspect payload; select mode. | Real Wazuh alert inspected; lab boundary and supported schema identified. |
| 2. Ingestion | Minimal FastAPI, security config, DB migrations, validate/normalize/store/dedupe, Redis/Celery when async processing begins. | Authenticated valid alert stored; malformed/unauthorized rejected; replay same identity. |
| 3. Detection/incidents | One deterministic rule, correlation key/window, incident and evidence lifecycle. | Suspicious fixture creates incident; benign fixture doesn't; replay doesn't duplicate. |
| 4. Investigation | One triage node/report first, then log analysis, evidence correlation and other assigned agents; checkpointing and run status. | First slice works, then persisted structured multi-agent results and safe failure/resume tests. |
| 5. Intelligence/assessment | Risk assessment, report quality, optional identity/intelligence/ATT&CK where approved/configured. | Evidence-linked report including uncertainties; missing/unavailable optional data visible. |
| 6. Controlled response | Single approved simulator playbook, authorization, approval, expiry, idempotency, verification, audit. | Rejected/expired/unauthorized can't execute; approved registered lab action recorded and verified. |
| 7. SOC UI | Simple React/TS screens for required views. | Analyst can browse, investigate and review/decide approvals through authorized APIs. |
| 8. Hardening/evaluation | Evaluation fixtures, metrics, observability profiles, threat model, docs and reproducible demo. | All minimum acceptance tests pass or blockers explicitly reported; measured lab results. |

Run tests continuously. Do not build code for later phases merely because its folder appears in the tree. If a dependency is missing or a gate cannot be verified, stop and report the blocker.
