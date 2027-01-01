from dataclasses import replace
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from sqlalchemy import (
    CheckConstraint, Column, Connection, DateTime, Engine, ForeignKey, Integer, String, Table,
    UniqueConstraint, Uuid, func, select, text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.exc import SQLAlchemyError

from tano.infrastructure.database import metadata
from tano.modules.agents.evidence import MAX_EVIDENCE, Evidence
from tano.modules.agents.triage.ollama import MODEL
from tano.modules.audit.application import AuditOutcome, AuditWriter, emit
from tano.modules.investigation.application.workflow import (
    Investigation, InvestigationIneligible, InvestigationNotFound, InvestigationRetryConflict, InvestigationUnavailable, TriageReport,
)


investigations = Table(
    "investigations",
    metadata,
    Column("id", Uuid, primary_key=True),
    Column("incident_id", Uuid, ForeignKey("incidents.id"), nullable=False),
    Column("requested_by", String(64), nullable=False),
    Column("correlation_id", Uuid, nullable=False),
    Column("status", String(16), server_default=text("'queued'"), nullable=False),
    Column("model", String(64), nullable=False),
    Column("created_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    Column("started_at", DateTime(timezone=True)),
    Column("finished_at", DateTime(timezone=True)),
    Column("report", JSONB),
    Column("error", String(64)),
    Column("prior_failure", String(64)),
    Column("input_tokens", Integer),
    Column("output_tokens", Integer),
    Column("elapsed_ms", Integer),
    UniqueConstraint("incident_id", name="uq_investigations_incident"),
    CheckConstraint(
        "status IN ('queued', 'running', 'completed', 'failed')",
        name="ck_investigations_status",
    ),
)
investigation_evidence = Table(
    "investigation_evidence",
    metadata,
    Column("id", Uuid, primary_key=True),
    Column("investigation_id", Uuid, ForeignKey("investigations.id"), nullable=False),
    Column("event_id", Uuid, ForeignKey("security_events.id"), nullable=False),
    Column("position", Integer, nullable=False),
    Column("facts", JSONB, nullable=False),
    UniqueConstraint("investigation_id", "position", name="uq_investigation_evidence_position"),
    UniqueConstraint("investigation_id", "event_id", name="uq_investigation_evidence_event"),
    CheckConstraint("position BETWEEN 1 AND 4", name="ck_investigation_evidence_position"),
)
view_columns = tuple(
    column for column in investigations.c if column.name not in {"requested_by", "correlation_id"}
)


RUN_LEASE = timedelta(seconds=120)


def dashboard_metrics(engine: Engine) -> dict:
    events = metadata.tables["security_events"]
    try:
        with engine.connect() as connection:
            latest = connection.execute(
                select(events.c.occurred_at, events.c.ingested_at).where(events.c.source == "wazuh")
                .order_by(events.c.ingested_at.desc(), events.c.id.desc()).limit(1)
            ).one_or_none()
            failed = connection.scalar(select(func.count()).select_from(investigations).where(
                investigations.c.status == "failed",
                investigations.c.finished_at >= func.now() - text("INTERVAL '24 hours'"),
            ))
            elapsed = connection.scalar(select(investigations.c.elapsed_ms).where(
                investigations.c.status == "completed", investigations.c.elapsed_ms.is_not(None),
            ).order_by(investigations.c.finished_at.desc(), investigations.c.id.desc()).limit(1))
            return {
                "postgres": "reachable",
                "last_ingested_at": latest.ingested_at if latest else None,
                "ingestion_lag_ms": round((latest.ingested_at - latest.occurred_at).total_seconds() * 1000)
                if latest else None,
                "failed_investigations_24h": failed,
                "last_model_ms": elapsed,
            }
    except SQLAlchemyError:
        return {"postgres": "unavailable"}


def read_investigation(engine: Engine, incident_id: UUID) -> Investigation:
    try:
        with engine.connect() as connection:
            row = connection.execute(
                select(*view_columns, func.clock_timestamp().label("observed_at"))
                .where(investigations.c.incident_id == incident_id)
            ).mappings().one_or_none()
            if row is None:
                raise InvestigationNotFound
            run = Investigation(**{column.key: row[column.key] for column in view_columns})
            return visible_run(run, row["observed_at"])
    except SQLAlchemyError:
        raise InvestigationUnavailable from None


def start_investigation(
    engine: Engine, incident_id: UUID, actor: str, correlation_id: UUID,
    *, audit: AuditWriter | None = None,
) -> Investigation:
    incidents = metadata.tables["incidents"]
    incident_events = metadata.tables["incident_events"]
    security_events = metadata.tables["security_events"]
    try:
        with engine.begin() as connection:
            status = connection.execute(
                select(incidents.c.status).where(incidents.c.id == incident_id).with_for_update()
            ).scalar_one_or_none()
            if status is None:
                raise InvestigationNotFound

            previous = connection.execute(
                select(*view_columns).where(investigations.c.incident_id == incident_id)
            ).mappings().one_or_none()
            if previous is not None:
                emit(audit, connection, "analyst", actor, "investigation:start", "investigation",
                     previous["id"], correlation_id, "replayed")
                return Investigation(**previous)
            if status != "open":
                raise InvestigationIneligible

            sources = connection.execute(
                select(
                    security_events.c.id, security_events.c.source, security_events.c.occurred_at,
                    security_events.c.severity, security_events.c.normalized_fields,
                    func.statement_timestamp().label("collected_at"),
                )
                .join(incident_events, incident_events.c.event_id == security_events.c.id)
                .where(incident_events.c.incident_id == incident_id, security_events.c.source == "wazuh")
                .order_by(security_events.c.occurred_at.desc(), security_events.c.id)
                .limit(MAX_EVIDENCE)
            ).all()
            if not sources:
                raise InvestigationIneligible

            run = connection.execute(
                investigations.insert().values(
                    id=uuid4(), incident_id=incident_id, requested_by=actor,
                    correlation_id=correlation_id, model=MODEL,
                ).returning(*view_columns)
            ).mappings().one()
            connection.execute(investigation_evidence.insert().inline(), [
                {
                    "id": uuid4(), "investigation_id": run["id"], "event_id": item.id,
                    "position": position,
                    "facts": {
                        "source": item.source,
                        "occurred_at": item.occurred_at.astimezone(UTC).isoformat(),
                        "collected_at": item.collected_at.astimezone(UTC).isoformat(),
                        "severity": item.severity,
                        "agent_name": item.normalized_fields.get("agent_name", ""),
                        "rule_id": "100100" if item.normalized_fields.get("rule_id") == "100100" else "unknown",
                        "event_type": "windows.application",
                    },
                }
                for position, item in enumerate(sources, 1)
            ])
            emit(audit, connection, "analyst", actor, "investigation:start", "investigation",
                 run["id"], correlation_id, "accepted")
            return Investigation(**run)
    except SQLAlchemyError:
        raise InvestigationUnavailable from None


def visible_run(run: Investigation, now: datetime) -> Investigation:
    if run.status == "running" and run.started_at is not None and now - run.started_at >= RUN_LEASE:
        return replace(run, status="failed", error="worker_interrupted")
    return run


def retry_investigation(
    engine: Engine, incident_id: UUID, actor: str, trace: UUID, *, audit: AuditWriter | None = None,
) -> Investigation:
    incidents = metadata.tables["incidents"]
    try:
        with engine.begin() as connection:
            status = connection.scalar(
                select(incidents.c.status).where(incidents.c.id == incident_id).with_for_update()
            )
            if status is None:
                raise InvestigationNotFound
            row = connection.execute(
                select(*view_columns, investigations.c.correlation_id)
                .where(investigations.c.incident_id == incident_id).with_for_update()
            ).mappings().one_or_none()
            if row is None:
                raise InvestigationNotFound
            if status != "open":
                raise InvestigationIneligible

            now = connection.scalar(select(func.clock_timestamp()))
            persisted = Investigation(**{column.key: row[column.key] for column in view_columns})
            run = visible_run(persisted, now)
            if run.prior_failure is not None and run.status in {"queued", "running", "completed"}:
                emit(audit, connection, "analyst", actor, "investigation.retry", "investigation", run.id, trace, "replayed")
                return run
            if not run.retryable:
                raise InvestigationRetryConflict
            if persisted.status == "running":
                emit(audit, connection, "service", "worker", "investigation.run", "investigation",
                     run.id, row["correlation_id"], "failed")
            updated = connection.execute(
                investigations.update().where(investigations.c.id == run.id)
                .values(status="queued", error=None, prior_failure=run.error, started_at=None, finished_at=None)
                .returning(*view_columns)
            ).mappings().one()
            emit(audit, connection, "analyst", actor, "investigation.retry", "investigation", run.id, trace, "accepted")
            return Investigation(**updated)
    except SQLAlchemyError:
        raise InvestigationUnavailable from None


def claim_investigation(
    engine: Engine, identity: UUID, *, audit: AuditWriter | None = None,
) -> tuple[datetime, tuple[Evidence, ...]] | None:
    with engine.begin() as connection:
        claimed = connection.execute(
            investigations.update()
            .where(investigations.c.id == identity, investigations.c.status == "queued")
            .values(status="running", started_at=func.clock_timestamp())
            .returning(investigations.c.correlation_id, investigations.c.started_at)
        ).one_or_none()
        if claimed is None:
            interrupted = connection.execute(
                investigations.update()
                .where(
                    investigations.c.id == identity,
                    investigations.c.status == "running",
                    investigations.c.started_at <= func.clock_timestamp() - RUN_LEASE,
                )
                .values(status="failed", error="worker_interrupted", finished_at=func.clock_timestamp())
                .returning(investigations.c.correlation_id)
            ).scalar_one_or_none()
            if interrupted is not None:
                emit(audit, connection, "service", "worker", "investigation.run", "investigation",
                     identity, interrupted, "failed")
            return None

        evidence = _read_scoped_logs(connection, identity)
        emit(audit, connection, "service", "worker", "investigation.run", "investigation",
             identity, claimed.correlation_id, "started")
        emit(audit, connection, "service", "worker", "tool.evidence_read", "investigation",
             identity, claimed.correlation_id, "succeeded")
        return claimed.started_at, evidence


def _read_scoped_logs(connection: Connection, investigation_id: UUID) -> tuple[Evidence, ...]:
    rows = connection.execute(
        select(
            investigation_evidence.c.id, investigation_evidence.c.event_id,
            investigation_evidence.c.position, investigation_evidence.c.facts,
        )
        .where(investigation_evidence.c.investigation_id == investigation_id)
        .order_by(investigation_evidence.c.position)
        .limit(MAX_EVIDENCE)
    ).mappings()
    return tuple(Evidence(**row) for row in rows)


def finish_investigation(
    engine: Engine, identity: UUID, started_at: datetime, result: TriageReport | None = None, error: str | None = None,
    *, audit: AuditWriter | None = None,
) -> None:
    values = {"status": "failed", "error": error} if result is None else {
        "status": "completed", "report": result.report,
        "input_tokens": result.input_tokens, "output_tokens": result.output_tokens,
        "elapsed_ms": result.elapsed_ms,
    }
    with engine.begin() as connection:
        correlation_id = connection.execute(
            investigations.update()
            .where(
                investigations.c.id == identity, investigations.c.status == "running",
                investigations.c.started_at == started_at,
            )
            .values(finished_at=func.clock_timestamp(), **values)
            .returning(investigations.c.correlation_id)
        ).scalar_one_or_none()
        if correlation_id is not None:
            emit(audit, connection, "service", "worker", "investigation.run", "investigation",
                 identity, correlation_id, "succeeded" if result is not None else "failed")


def audit_model_use(
    engine: Engine, identity: UUID, started_at: datetime, outcome: AuditOutcome, audit: AuditWriter,
) -> None:
    with engine.begin() as connection:
        correlation_id = connection.scalar(select(investigations.c.correlation_id).where(
            investigations.c.id == identity, investigations.c.started_at == started_at,
            investigations.c.status == "running",
        ))
        if correlation_id is not None:
            emit(audit, connection, "service", "worker", "tool.ollama", "investigation",
                 identity, correlation_id, outcome)
