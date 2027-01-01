from collections.abc import Callable
from typing import Annotated, Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field
from sqlalchemy import Connection

ActorType = Literal["analyst", "service", "anonymous"]
ResourceType = Literal["event", "incident", "investigation", "approval", "execution", "audit"]
AuditAction = Literal[
    "ingestion.receive", "detection.process", "incident.open", "incident.link", "incident:assign", "incident:update",
    "incident:close", "incident.read", "investigation:start", "investigation:read", "investigation.retry", "investigation.run",
    "tool.evidence_read", "tool.ollama", "approval.request", "approval.read", "approval.decide",
    "response.execute", "response.reconcile", "tool.simulator_write", "response.verify", "tool.simulator_read", "audit.read",
]
AuditOutcome = Literal[
    "accepted", "replayed", "succeeded", "denied", "failed", "started", "ignored", "matched",
    "approved", "rejected", "verified", "unavailable",
]


class AuditEvent(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    actor_type: ActorType
    actor_id: Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")]
    action: AuditAction
    resource_type: ResourceType
    resource_id: UUID | None = None
    correlation_id: UUID
    outcome: AuditOutcome
    http_status: Annotated[int, Field(ge=400, le=599)] | None = None


class AuditEntry(AuditEvent):
    id: UUID
    occurred_at: AwareDatetime


AuditWriter = Callable[[Connection, AuditEvent], None]
AuditSink = Callable[[AuditEvent], None]


class AuditUnavailable(Exception):
    """Audit history could not be retrieved."""


def emit(
    writer: AuditWriter | None, connection: Connection, actor_type: ActorType, actor_id: str,
    action: AuditAction, resource_type: ResourceType, resource_id: UUID, correlation_id: UUID,
    outcome: AuditOutcome,
) -> None:
    if writer is not None:
        writer(connection, AuditEvent(
            actor_type=actor_type, actor_id=actor_id, action=action, resource_type=resource_type,
            resource_id=resource_id, correlation_id=correlation_id, outcome=outcome,
        ))


def record_denial(
    sink: AuditSink | None, actor_type: ActorType, actor_id: str, action: AuditAction,
    resource_type: ResourceType, resource_id: UUID | None, correlation_id: UUID, http_status: int,
) -> None:
    if sink is not None:
        sink(AuditEvent(
            actor_type=actor_type, actor_id=actor_id, action=action, resource_type=resource_type,
            resource_id=resource_id, correlation_id=correlation_id,
            outcome="failed" if http_status >= 500 else "denied", http_status=http_status,
        ))
