from collections.abc import Callable
from dataclasses import dataclass
from uuid import UUID

from tano.modules.ingestion.domain.events import SecurityEvent


@dataclass(frozen=True, slots=True)
class IngestionReceipt:
    event_id: UUID
    created: bool


EventWriter = Callable[[SecurityEvent, bytes], IngestionReceipt]


class EventStorageUnavailable(Exception):
    """The event transaction could not be confirmed."""
