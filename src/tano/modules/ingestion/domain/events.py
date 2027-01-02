from dataclasses import dataclass
from datetime import datetime


@dataclass(frozen=True, slots=True)
class SecurityEvent:
    source_event_id: str
    occurred_at: datetime
    source_alert_at: datetime
    asset_id: str
    severity: int
    fields: dict[str, str]

    source = "wazuh"
    event_type = "windows.application"
    schema_version = 1
