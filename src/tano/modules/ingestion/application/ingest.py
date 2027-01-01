from collections.abc import Callable
from dataclasses import dataclass
from uuid import UUID

from tano.modules.ingestion.domain.events import SecurityEvent


@dataclass(frozen=True, slots=True)
class IngestionReceipt:
    event_id: UUID
    created: bool


EventWriter = Callable[[SecurityEvent, bytes, UUID], IngestionReceipt]


class EventStorageUnavailable(Exception):
    """The event transaction could not be confirmed."""


class EventQueueUnavailable(Exception):
    """The alert is stored but scheduling could not be confirmed."""


def ingest_and_schedule(
    event: SecurityEvent,
    raw: bytes,
    correlation_id: UUID,
    *,
    write_event: EventWriter,
    schedule: Callable[[UUID], None],
) -> IngestionReceipt:
    receipt = write_event(event, raw, correlation_id)
    # A duplicate can recover a failed handoff. The worker checks durable processing state.
    schedule(receipt.event_id)
    return receipt
