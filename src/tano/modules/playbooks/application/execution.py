from collections.abc import Set
from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict

from tano.modules.incidents.application.lifecycle import Analyst
from tano.modules.playbooks.application.approvals import ActionBinding, Approval, approval_status

ExecutionConflictCode = Literal[
    "approval_binding_mismatch", "approval_not_approved", "approval_expired",
    "approval_invalidated", "simulation_already_contained", "simulation_outcome_unconfirmed",
    "simulation_execution_not_recorded",
]
ExecutionPermissionCode = Literal[
    "execution_permission_denied", "simulation_execution_disabled", "approver_permission_invalid",
]
VerificationStatus = Literal["verified", "failed", "unavailable"]


class ExecutionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    binding: ActionBinding


class SimulationExecution(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: UUID
    approval_id: UUID
    incident_id: UUID
    executed_by: str
    correlation_id: UUID
    status: Literal["succeeded"]
    verification_status: VerificationStatus
    verification_checked_at: AwareDatetime | None
    created_at: AwareDatetime
    finished_at: AwareDatetime


class ExecutionConflict(Exception):
    def __init__(self, code: ExecutionConflictCode) -> None:
        super().__init__(code)
        self.code = code


class ExecutionPermissionDenied(Exception):
    def __init__(self, code: ExecutionPermissionCode) -> None:
        super().__init__(code)
        self.code = code


class ExecutionStorageUnavailable(Exception):
    """The execution transaction could not be confirmed."""


def require_execution_access(actor: Analyst, enabled: bool) -> None:
    if "playbook:execute" not in actor.permissions:
        raise ExecutionPermissionDenied("execution_permission_denied")
    if not enabled:
        raise ExecutionPermissionDenied("simulation_execution_disabled")


def require_executable_approval(
    approval: Approval,
    requested: ExecutionRequest,
    now: datetime,
    current_version: datetime | None,
    authorized_approvers: Set[str],
) -> None:
    if requested.binding != approval.binding:
        raise ExecutionConflict("approval_binding_mismatch")
    status = approval_status(approval, now, current_version)
    if status == "expired":
        raise ExecutionConflict("approval_expired")
    if status == "invalidated":
        raise ExecutionConflict("approval_invalidated")
    if status != "approved":
        raise ExecutionConflict("approval_not_approved")
    if approval.decided_by not in authorized_approvers or approval.decided_by == approval.requested_by:
        raise ExecutionPermissionDenied("approver_permission_invalid")
