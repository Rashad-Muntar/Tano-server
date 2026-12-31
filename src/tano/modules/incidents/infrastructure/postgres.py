from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    Column, Connection, DateTime, ForeignKey, Integer, String, Table,
    UniqueConstraint, Uuid, func, text,
)
from sqlalchemy.dialects.postgresql import insert

from tano.infrastructure.database import metadata
incidents = Table(
    "incidents",
    metadata,
    Column("id", Uuid, primary_key=True),
    Column("source", String(32), nullable=False),
    Column("asset_id", String(16), nullable=False),
    Column("rule_id", String(32), nullable=False),
    Column("window_start", DateTime(timezone=True), nullable=False),
    Column("title", String(128), nullable=False),
    Column("status", String(16), server_default=text("'open'"), nullable=False),
    Column("severity", Integer, nullable=False),
    Column("created_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    Column("updated_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    UniqueConstraint(
        "source", "asset_id", "rule_id", "window_start",
        name="uq_incidents_correlation_window",
    ),
)
incident_events = Table(
    "incident_events",
    metadata,
    Column("incident_id", Uuid, ForeignKey("incidents.id"), primary_key=True),
    Column("event_id", Uuid, ForeignKey("security_events.id"), primary_key=True),
)


def link_event(
    connection: Connection,
    *,
    event_id: UUID,
    source: str,
    asset_id: str,
    rule_id: str,
    window_start: datetime,
    severity: int,
) -> UUID:
    candidate = insert(incidents).values(
        id=uuid4(),
        source=source,
        asset_id=asset_id,
        rule_id=rule_id,
        window_start=window_start,
        title="Wazuh Windows Application alert",
        severity=severity,
    )
    incident_id = connection.execute(
        candidate.on_conflict_do_update(
            constraint="uq_incidents_correlation_window",
            set_={
                "severity": func.greatest(incidents.c.severity, candidate.excluded.severity),
                "updated_at": func.now(),
            },
        ).returning(incidents.c.id)
    ).scalar_one()
    connection.execute(incident_events.insert().values(incident_id=incident_id, event_id=event_id))
    return incident_id
