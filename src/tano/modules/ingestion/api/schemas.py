from datetime import UTC, datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from tano.modules.ingestion.domain.events import SecurityEvent

Timestamp = Annotated[str, Field(
    max_length=40,
    pattern=r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:?\d{2})$",
)]


class WazuhObject(BaseModel):
    model_config = ConfigDict(strict=True, extra="ignore")


class Agent(WazuhObject):
    id: Annotated[str, Field(pattern=r"^[0-9]{1,16}$")]
    name: Annotated[str, Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._-]+$")]


class Rule(WazuhObject):
    id: Literal["100100"]
    level: Annotated[int, Field(ge=0, le=16)]
    description: Annotated[str, Field(min_length=1, max_length=512)]


class Decoder(WazuhObject):
    name: Literal["windows_eventchannel"]


class WindowsSystem(WazuhObject):
    providerName: Literal["TanoLab"]
    eventID: Literal["100"]
    channel: Literal["Application"]
    systemTime: Timestamp

    @field_validator("systemTime")
    @classmethod
    def validate_time(cls, value: str) -> str:
        try:
            datetime.fromisoformat(value).astimezone(UTC)
        except OverflowError:
            raise ValueError("Timestamp is outside the UTC range") from None
        return value


class WindowsEvent(WazuhObject):
    system: WindowsSystem


class AlertData(WazuhObject):
    win: WindowsEvent


class WazuhAlert(WazuhObject):
    id: Annotated[str, Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._-]+$")]
    timestamp: Timestamp
    agent: Agent
    rule: Rule
    decoder: Decoder
    data: AlertData

    @field_validator("timestamp")
    @classmethod
    def validate_time(cls, value: str) -> str:
        try:
            datetime.fromisoformat(value).astimezone(UTC)
        except OverflowError:
            raise ValueError("Timestamp is outside the UTC range") from None
        return value

    def normalized(self) -> SecurityEvent:
        windows = self.data.win.system
        return SecurityEvent(
            source_event_id=self.id,
            occurred_at=datetime.fromisoformat(windows.systemTime).astimezone(UTC),
            source_alert_at=datetime.fromisoformat(self.timestamp).astimezone(UTC),
            asset_id=self.agent.id,
            severity=self.rule.level,
            fields={
                "agent_name": self.agent.name,
                "rule_id": self.rule.id,
                "provider": windows.providerName,
                "channel": windows.channel,
                "windows_event_id": windows.eventID,
            },
        )
