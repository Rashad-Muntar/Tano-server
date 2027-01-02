from datetime import datetime, timedelta
from typing import Annotated, Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

Identifier = Annotated[str, Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")]
Decision = Literal["approved", "rejected"]
ApprovalStatus = Literal["pending", "approved", "rejected", "expired", "invalidated"]
ApprovalConflictCode = Literal[
    "incident_not_eligible", "approval_binding_mismatch", "approval_expired",
    "approval_invalidated", "approval_already_decided",
]
APPROVAL_LIFETIME = timedelta(minutes=15)


class SessionParameters(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    session_id: Identifier


class Preconditions(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    incident_id: UUID
    incident_version: AwareDatetime


class ActionBinding(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    action: Identifier
    target: Identifier
    parameters: SessionParameters
    preconditions: Preconditions


class ApprovalDecision(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    decision: Decision
    binding: ActionBinding


class Approval(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: UUID
    binding: ActionBinding
    rationale: str
    expected_impact: str
    requested_by: Identifier
    created_at: AwareDatetime
    expires_at: AwareDatetime
    decision: Decision | None
    decided_by: Identifier | None
    decided_at: AwareDatetime | None


class ApprovalView(Approval):
    status: ApprovalStatus


def simulation_binding(incident_id: UUID, version: datetime) -> ActionBinding:
    return ActionBinding(
        action="simulate_account_session_containment",
        target="lab-session-simulator",
        parameters=SessionParameters(session_id="demo-session"),
        preconditions=Preconditions(incident_id=incident_id, incident_version=version),
    )


class ApprovalNotFound(Exception):
    """The requested approval or incident is unavailable."""


class ApprovalPermissionDenied(Exception):
    """The actor may not decide this request."""


class ApprovalStorageUnavailable(Exception):
    """The approval transaction could not be confirmed."""


class ApprovalConflict(Exception):
    def __init__(self, code: ApprovalConflictCode) -> None:
        super().__init__(code)
        self.code = code


def approval_status(
    approval: Approval, now: datetime, current_version: datetime | None,
) -> ApprovalStatus:
    if approval.decision == "rejected":
        return "rejected"
    if now >= approval.expires_at:
        return "expired"
    if current_version is None or approval.binding != simulation_binding(
        approval.binding.preconditions.incident_id, current_version,
    ):
        return "invalidated"
    return approval.decision or "pending"


def require_pending(
    approval: Approval, requested: ApprovalDecision, now: datetime, current_version: datetime | None,
) -> None:
    if requested.binding != approval.binding:
        raise ApprovalConflict("approval_binding_mismatch")
    status = approval_status(approval, now, current_version)
    if status == "expired":
        raise ApprovalConflict("approval_expired")
    if status == "invalidated":
        raise ApprovalConflict("approval_invalidated")
    if status != "pending":
        raise ApprovalConflict("approval_already_decided")
