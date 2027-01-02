import logging
from uuid import UUID, uuid4

from sqlalchemy import (
    Column, Connection, DateTime, Engine, Index, Integer, String, Table, Uuid, func, select,
)
from sqlalchemy.exc import SQLAlchemyError

from tano.infrastructure.database import metadata
from tano.modules.audit.application import AuditEntry, AuditEvent, AuditUnavailable


logger = logging.getLogger(__name__)
audit_events = Table(
    "audit_events",
    metadata,
    Column("id", Uuid, primary_key=True),
    Column("occurred_at", DateTime(timezone=True), server_default=func.clock_timestamp(), nullable=False),
    Column("actor_type", String(12), nullable=False),
    Column("actor_id", String(64), nullable=False),
    Column("action", String(32), nullable=False),
    Column("resource_type", String(16), nullable=False),
    Column("resource_id", Uuid),
    Column("correlation_id", Uuid, nullable=False),
    Column("outcome", String(16), nullable=False),
    Column("http_status", Integer),
    Index("ix_audit_events_occurred_at", "occurred_at", "id"),
    Index("ix_audit_events_correlation_id", "correlation_id"),
)


def append_event(connection: Connection, event: AuditEvent) -> None:
    connection.execute(audit_events.insert().inline().values(id=uuid4(), **event.model_dump()))


def persist_event(engine: Engine, event: AuditEvent) -> None:
    with engine.begin() as connection:
        append_event(connection, event)


def persist_denial(engine: Engine, event: AuditEvent) -> None:
    try:
        persist_event(engine, event)
    except SQLAlchemyError:
        logger.warning("Audit append unavailable action=%s correlation_id=%s", event.action, event.correlation_id)


def read_events(engine: Engine, limit: int, correlation_id: UUID | None) -> list[AuditEntry]:
    try:
        with engine.connect() as connection:
            query = select(audit_events).order_by(audit_events.c.occurred_at.desc(), audit_events.c.id.desc())
            if correlation_id is not None:
                query = query.where(audit_events.c.correlation_id == correlation_id)
            rows = connection.execute(query.limit(limit)).mappings()
            return [AuditEntry.model_validate(row) for row in rows]
    except SQLAlchemyError:
        raise AuditUnavailable from None
