from collections.abc import Callable, Set
from dataclasses import dataclass
from typing import Literal
from uuid import UUID

from tano.modules.incidents.domain.lifecycle import (
    AssignIncident, Incident, IncidentCommand, IncidentPermission,
)


AnalystPermission = IncidentPermission | Literal[
    "incident:read", "investigation:start", "investigation:read", "approval:request", "approval:decide", "playbook:execute", "audit:read",
]


@dataclass(frozen=True, slots=True)
class Analyst:
    id: str
    permissions: frozenset[AnalystPermission]


IncidentWriter = Callable[[UUID, IncidentCommand, str, UUID], Incident]


class IncidentPermissionDenied(Exception):
    """The analyst lacks the requested permission."""


class UnknownAssignee(Exception):
    """The assignee is not registered as an analyst."""


class IncidentNotFound(Exception):
    """The incident does not exist."""


class IncidentStorageUnavailable(Exception):
    """The incident transaction could not be confirmed."""


def change_incident(
    actor: Analyst,
    incident_id: UUID,
    command: IncidentCommand,
    correlation_id: UUID,
    *,
    analyst_ids: Set[str],
    write_incident: IncidentWriter,
) -> Incident:
    if command.permission not in actor.permissions:
        raise IncidentPermissionDenied
    if isinstance(command, AssignIncident) and command.assignee_id not in analyst_ids:
        raise UnknownAssignee
    return write_incident(incident_id, command, actor.id, correlation_id)
