from dataclasses import dataclass
from uuid import UUID

MAX_EVIDENCE = 4


@dataclass(frozen=True, slots=True)
class Evidence:
    id: UUID
    event_id: UUID
    position: int
    facts: dict[str, str | int]

    @property
    def reference(self) -> str:
        return f"E{self.position}"
