from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    CheckConstraint, Column, Connection, DateTime, Engine, ForeignKey, Integer, String,
    Table, UniqueConstraint, Uuid, func, select, text,
)
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import SQLAlchemyError

from tano.infrastructure.database import metadata
from tano.modules.audit.application import AuditWriter, emit
from tano.modules.incidents.application.lifecycle import IncidentNotFound, IncidentStorageUnavailable
from tano.modules.incidents.domain.lifecycle import Incident, IncidentCommand, transition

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
    Column("description", String(4000)),
    Column("assignee_id", String(64)),
    Column("closed_at", DateTime(timezone=True)),
    UniqueConstraint(
        "source", "asset_id", "rule_id", "window_start",
        name="uq_incidents_correlation_window",
    ),
    CheckConstraint(
        "(status = 'open' AND closed_at IS NULL) OR (status = 'closed' AND closed_at IS NOT NULL)",
        name="ck_incidents_lifecycle",
    ),
)
incident_events = Table(
    "incident_events",
    metadata,
    Column("incident_id", Uuid, ForeignKey("incidents.id"), primary_key=True),
    Column("event_id", Uuid, ForeignKey("security_events.id"), primary_key=True),
)
incident_mutations = Table(
    "incident_mutations",
    metadata,
    Column("correlation_id", Uuid, primary_key=True),
    Column("incident_id", Uuid, ForeignKey("incidents.id"), nullable=False),
    Column("actor_id", String(64), nullable=False),
    Column("operation", String(24), nullable=False),
    Column("occurred_at", DateTime(timezone=True), server_default=func.clock_timestamp(), nullable=False),
)
lifecycle_columns = (
    incidents.c.id, incidents.c.title, incidents.c.description, incidents.c.severity,
    incidents.c.status, incidents.c.assignee_id, incidents.c.created_at,
    incidents.c.updated_at, incidents.c.closed_at,
)


summary_columns = (*lifecycle_columns, incidents.c.source, incidents.c.asset_id, incidents.c.rule_id, incidents.c.window_start)


def list_incidents(
    engine: Engine, *, source: str | None, asset_id: str | None, severity: int | None,
    status: str | None, since: datetime | None, until: datetime | None, limit: int, offset: int,
) -> dict:
    query = select(*summary_columns)
    for column, value in (
        (incidents.c.source, source), (incidents.c.asset_id, asset_id),
        (incidents.c.severity, severity), (incidents.c.status, status),
    ):
        if value is not None:
            query = query.where(column == value)
    if since is not None:
        query = query.where(incidents.c.window_start >= since)
    if until is not None:
        query = query.where(incidents.c.window_start <= until)
    query = query.order_by(incidents.c.window_start.desc(), incidents.c.id.desc()).offset(offset).limit(limit + 1)
    try:
        with engine.connect() as connection:
            rows = connection.execute(query).mappings().all()
            return {"incidents": [dict(row) for row in rows[:limit]], "has_more": len(rows) > limit}
    except SQLAlchemyError:
        raise IncidentStorageUnavailable from None


def read_incident(engine: Engine, incident_id: UUID, offset: int = 0) -> dict:
    try:
        with engine.connect() as connection:
            row = connection.execute(
                select(*summary_columns).where(incidents.c.id == incident_id)
            ).mappings().one_or_none()
            if row is None:
                raise IncidentNotFound
            events = metadata.tables["security_events"]
            evidence = connection.execute(
                select(
                    events.c.id, events.c.source, events.c.severity, events.c.occurred_at,
                    *(events.c.normalized_fields[key].astext.label(key) for key in (
                        "agent_name", "rule_id", "provider", "channel", "windows_event_id",
                    )),
                )
                .select_from(incident_events.join(events, incident_events.c.event_id == events.c.id))
                .where(incident_events.c.incident_id == incident_id)
                .order_by(events.c.occurred_at, events.c.id).offset(offset).limit(51)
            ).mappings().all()
            return {**row, "evidence": [dict(item) for item in evidence[:50]], "has_more_evidence": len(evidence) > 50}
    except SQLAlchemyError:
        raise IncidentStorageUnavailable from None


def link_event(
    connection: Connection,
    *,
    event_id: UUID,
    source: str,
    asset_id: str,
    rule_id: str,
    window_start: datetime,
    severity: int,
    correlation_id: UUID | None = None,
    audit: AuditWriter | None = None,
) -> UUID:
    candidate_id = uuid4()
    candidate = insert(incidents).values(
        id=candidate_id,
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
                "updated_at": func.clock_timestamp(),
            },
            where=incidents.c.status == "open",
        ).returning(incidents.c.id)
    ).scalar_one_or_none()
    if incident_id is None:
        # A closed incident can receive evidence within its window without reopening.
        incident_id = connection.execute(
            select(incidents.c.id).where(
                incidents.c.source == source,
                incidents.c.asset_id == asset_id,
                incidents.c.rule_id == rule_id,
                incidents.c.window_start == window_start,
            )
        ).scalar_one()

    connection.execute(incident_events.insert().values(incident_id=incident_id, event_id=event_id))
    if incident_id == candidate_id:
        emit(audit, connection, "service", "worker", "incident.open", "incident",
             incident_id, correlation_id or event_id, "succeeded")
    emit(audit, connection, "service", "worker", "incident.link", "incident",
         incident_id, correlation_id or event_id, "succeeded")
    return incident_id


def mutate_incident(
    engine: Engine,
    incident_id: UUID,
    command: IncidentCommand,
    actor_id: str,
    correlation_id: UUID,
    *,
    audit: AuditWriter | None = None,
) -> Incident:
    try:
        with engine.begin() as connection:
            row = connection.execute(
                select(*lifecycle_columns).where(incidents.c.id == incident_id).with_for_update()
            ).mappings().one_or_none()
            if row is None:
                raise IncidentNotFound

            incident = Incident(**row)
            now = max(incident.updated_at, connection.execute(select(func.clock_timestamp())).scalar_one())
            updated = transition(incident, command, now)
            connection.execute(incidents.update().where(incidents.c.id == incident_id).values(
                title=updated.title,
                description=updated.description,
                severity=updated.severity,
                status=updated.status,
                assignee_id=updated.assignee_id,
                closed_at=updated.closed_at,
                updated_at=updated.updated_at,
            ))
            connection.execute(incident_mutations.insert().inline().values(
                correlation_id=correlation_id,
                incident_id=incident_id,
                actor_id=actor_id,
                operation=command.permission,
            ))
            emit(audit, connection, "analyst", actor_id, command.permission, "incident",
                 incident_id, correlation_id, "succeeded")
            return updated
    except SQLAlchemyError:
        raise IncidentStorageUnavailable from None
