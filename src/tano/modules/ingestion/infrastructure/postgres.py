from uuid import uuid4

from sqlalchemy import (
    Column, DateTime, Engine, Integer, LargeBinary, MetaData, String, Table,
    UniqueConstraint, Uuid, func, select,
)
from sqlalchemy.dialects.postgresql import JSONB, insert
from sqlalchemy.exc import SQLAlchemyError

from tano.modules.ingestion.application.ingest import EventStorageUnavailable, IngestionReceipt
from tano.modules.ingestion.domain.events import SecurityEvent

metadata = MetaData()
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


def store_event(engine: Engine, event: SecurityEvent, raw: bytes) -> IngestionReceipt:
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
                return IngestionReceipt(event_id=event_id, created=True)

            # Under READ COMMITTED, this statement sees the transaction that won the insert.
            existing_id = connection.execute(
                select(security_events.c.id).where(
                    security_events.c.source == event.source,
                    security_events.c.source_event_id == event.source_event_id,
                )
            ).scalar_one()
            return IngestionReceipt(event_id=existing_id, created=False)
    except SQLAlchemyError:
        raise EventStorageUnavailable from None
