from dataclasses import dataclass, replace
from datetime import datetime
from typing import ClassVar, Literal, TypedDict
from uuid import UUID

IncidentPermission = Literal["incident:assign", "incident:update", "incident:close"]


@dataclass(frozen=True, slots=True)
class Incident:
    id: UUID
    title: str
    description: str | None
    severity: int
    status: Literal["open", "closed"]
    assignee_id: str | None
    created_at: datetime
    updated_at: datetime
    closed_at: datetime | None


class IncidentEdits(TypedDict, total=False):
    title: str
    description: str | None
    severity: int


@dataclass(frozen=True, slots=True)
class AssignIncident:
    assignee_id: str
    permission: ClassVar[IncidentPermission] = "incident:assign"


@dataclass(frozen=True, slots=True)
class UpdateIncident:
    edits: IncidentEdits
    permission: ClassVar[IncidentPermission] = "incident:update"


@dataclass(frozen=True, slots=True)
class CloseIncident:
    permission: ClassVar[IncidentPermission] = "incident:close"


IncidentCommand = AssignIncident | UpdateIncident | CloseIncident


class IncidentClosed(Exception):
    """Only open incidents accept analyst changes."""


def transition(incident: Incident, command: IncidentCommand, now: datetime) -> Incident:
    if incident.status != "open":
        raise IncidentClosed
    if isinstance(command, AssignIncident):
        return replace(incident, assignee_id=command.assignee_id, updated_at=now)
    if isinstance(command, UpdateIncident):
        return replace(incident, updated_at=now, **command.edits)
    return replace(incident, status="closed", closed_at=now, updated_at=now)
