from datetime import UTC, datetime
from uuid import uuid4

import pytest

from tano.modules.playbooks.application.approvals import (
    APPROVAL_LIFETIME, Approval, ApprovalConflict, ApprovalDecision, approval_status, require_pending,
    simulation_binding,
)


def test_expiry_is_inclusive_and_keeps_a_recorded_decision():
    now = datetime(2027, 1, 1, tzinfo=UTC)
    binding = simulation_binding(uuid4(), now)
    pending = Approval(
        id=uuid4(), binding=binding, rationale="Lab fixture", expected_impact="Simulation",
        requested_by="requester", created_at=now, expires_at=now + APPROVAL_LIFETIME,
        decision=None, decided_by=None, decided_at=None,
    )
    decision = ApprovalDecision(decision="approved", binding=binding)
    require_pending(pending, decision, now, now)
    with pytest.raises(ApprovalConflict, match="approval_expired"):
        require_pending(pending, decision, pending.expires_at, now)

    approved = pending.model_copy(update={"decision": "approved", "decided_by": "reviewer", "decided_at": now})
    assert approval_status(approved, pending.expires_at, now) == "expired"
    assert approved.decision == "approved" and approved.decided_by == "reviewer"
