from dataclasses import dataclass
from datetime import datetime


@dataclass(frozen=True, slots=True)
class DetectionEvent:
    source: str
    asset_id: str
    occurred_at: datetime
    severity: int
    rule_id: str | None
