from uuid import UUID, uuid4

from sqlalchemy import (
    CheckConstraint, Column, Connection, DateTime, Engine, ForeignKey, Integer,
    LargeBinary, String, Table, UniqueConstraint, Uuid, func, select, text,
)
from sqlalchemy.dialects.postgresql import JSONB, insert
from sqlalchemy.exc import SQLAlchemyError

from tano.infrastructure.database import metadata
from tano.modules.audit.application import AuditWriter, emit
from tano.modules.ingestion.application.ingest import EventStorageUnavailable, IngestionReceipt
from tano.modules.ingestion.application.processing import DetectionEvent
from tano.modules.ingestion.domain.events import SecurityEvent

security_events = Table(
    "security_events",
    metadata,
    Column("id", Uuid, primary_key=True),
    Column("source", String(32), nullable=False),
    Column("source_event_id", String(128), nullable=False),
    Column("event_type", String(64), nullable=False),
    Column("occurred_at", DateTime(timezone=True), nullable=False),
    Column("source_alert_at", DateTime(timezone=True), nullable=False),
    Column("ingested_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    Column("asset_id", String(16), nullable=False),
    Column("severity", Integer, nullable=False),
    Column("schema_version", Integer, nullable=False),
    Column("normalized_fields", JSONB, nullable=False),
    Column("raw_payload", LargeBinary, nullable=False),
    UniqueConstraint("source", "source_event_id", name="uq_security_events_source_identity"),
)
event_processing = Table(
    "event_processing",
    metadata,
    Column("event_id", Uuid, ForeignKey("security_events.id"), primary_key=True),
    Column("outcome", String(16), server_default=text("'pending'"), nullable=False),
    Column("processed_at", DateTime(timezone=True)),
    Column("correlation_id", Uuid),
    CheckConstraint("outcome IN ('pending', 'ignored', 'matched')", name="ck_event_processing_outcome"),
)


def store_event(
    engine: Engine, event: SecurityEvent, raw: bytes, correlation_id: UUID | None = None,
    *, audit: AuditWriter | None = None,
) -> IngestionReceipt:
    statement = (
        insert(security_events)
        .values(
            id=uuid4(),
            source=event.source,
            source_event_id=event.source_event_id,
            event_type=event.event_type,
            occurred_at=event.occurred_at,
            source_alert_at=event.source_alert_at,
            asset_id=event.asset_id,
            severity=event.severity,
            schema_version=event.schema_version,
            normalized_fields=event.fields,
            raw_payload=raw,
        )
        .on_conflict_do_nothing(constraint="uq_security_events_source_identity")
        .returning(security_events.c.id)
    )

    try:
        with engine.begin() as connection:
            event_id = connection.execute(statement).scalar_one_or_none()
            if event_id is not None:
                connection.execute(event_processing.insert().values(
                    event_id=event_id, correlation_id=correlation_id,
                ).inline())
                emit(audit, connection, "service", "wazuh", "ingestion.receive", "event",
                     event_id, correlation_id or event_id, "accepted")
                return IngestionReceipt(event_id=event_id, created=True)

            # Under READ COMMITTED, this statement sees the transaction that won the insert.
            existing_id = connection.execute(
                select(security_events.c.id).where(
                    security_events.c.source == event.source,
                    security_events.c.source_event_id == event.source_event_id,
                )
            ).scalar_one()
            emit(audit, connection, "service", "wazuh", "ingestion.receive", "event",
                 existing_id, correlation_id or existing_id, "replayed")
            return IngestionReceipt(event_id=existing_id, created=False)
    except SQLAlchemyError:
        raise EventStorageUnavailable from None


def pending_event(connection: Connection, event_id: UUID) -> DetectionEvent | None:
    pending = connection.execute(
        select(event_processing.c.correlation_id)
        .where(event_processing.c.event_id == event_id, event_processing.c.outcome == "pending")
        .with_for_update()
    ).one_or_none()
    if pending is None:
        return None

    row = connection.execute(
        select(
            security_events.c.source,
            security_events.c.asset_id,
            security_events.c.occurred_at,
            security_events.c.severity,
            security_events.c.normalized_fields,
        ).where(security_events.c.id == event_id)
    ).one()
    return DetectionEvent(
        source=row.source,
        asset_id=row.asset_id,
        occurred_at=row.occurred_at,
        severity=row.severity,
        rule_id=row.normalized_fields.get("rule_id"),
        correlation_id=pending.correlation_id,
    )


def finish_event(connection: Connection, event_id: UUID, outcome: str) -> None:
    connection.execute(
        event_processing.update()
        .where(event_processing.c.event_id == event_id)
        .values(outcome=outcome, processed_at=func.now())
    )
