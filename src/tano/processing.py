from uuid import UUID

from sqlalchemy import Engine

from tano.modules.audit.application import AuditOutcome, AuditWriter, emit
from tano.modules.detection.domain.rules import RULE_ID, match_window
from tano.modules.incidents.infrastructure.postgres import link_event
from tano.modules.ingestion.infrastructure.postgres import finish_event, pending_event


def process_event(engine: Engine, event_id: UUID, *, audit: AuditWriter | None = None) -> str | None:
    with engine.begin() as connection:
        event = pending_event(connection, event_id)
        if event is None:
            return None

        window = match_window(event.rule_id, event.severity, event.occurred_at)
        outcome: AuditOutcome = "ignored"
        if window is not None:
            link_event(
                connection,
                event_id=event_id,
                source=event.source,
                asset_id=event.asset_id,
                rule_id=RULE_ID,
                window_start=window,
                severity=event.severity,
                correlation_id=event.correlation_id,
                audit=audit,
            )
            outcome = "matched"

        finish_event(connection, event_id, outcome)
        emit(audit, connection, "service", "worker", "detection.process", "event",
             event_id, event.correlation_id or event_id, outcome)
        return outcome
