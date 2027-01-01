from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    CheckConstraint, Column, Connection, DateTime, Engine, ForeignKey, String, Table, Uuid,
    func, select,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.exc import SQLAlchemyError

from tano.infrastructure.database import metadata
from tano.modules.playbooks.application.approvals import (
    APPROVAL_LIFETIME, Approval, ApprovalConflict, ApprovalDecision, ApprovalNotFound,
    ApprovalPermissionDenied, ApprovalStorageUnavailable, ApprovalView, approval_status,
    require_pending, simulation_binding,
)


approvals = Table(
    "approvals",
    metadata,
    Column("id", Uuid, primary_key=True),
    Column("incident_id", Uuid, ForeignKey("incidents.id"), nullable=False),
    Column("binding", JSONB, nullable=False),
    Column("rationale", String(160), nullable=False),
    Column("expected_impact", String(160), nullable=False),
    Column("requested_by", String(64), nullable=False),
    Column("request_correlation_id", Uuid, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("expires_at", DateTime(timezone=True), nullable=False),
    Column("decision", String(8)),
    Column("decided_by", String(64)),
    Column("decided_at", DateTime(timezone=True)),
    Column("decision_correlation_id", Uuid),
    CheckConstraint("expires_at > created_at", name="ck_approvals_expiry"),
    CheckConstraint(
        "(decision IS NULL AND decided_by IS NULL AND decided_at IS NULL "
        "AND decision_correlation_id IS NULL) OR "
        "(decision IS NOT NULL AND decision IN ('approved', 'rejected') "
        "AND decided_by IS NOT NULL AND decided_by <> requested_by "
        "AND decided_at IS NOT NULL AND decided_at >= created_at AND decided_at < expires_at "
        "AND decision_correlation_id IS NOT NULL)",
        name="ck_approvals_decision",
    ),
)
view_columns = tuple(approvals.c[field] for field in Approval.model_fields)


def _incident_version(connection: Connection, incident_id: UUID, *, lock: bool) -> datetime | None:
    incidents = metadata.tables["incidents"]
    query = select(incidents.c.status, incidents.c.updated_at).where(incidents.c.id == incident_id)
    row = connection.execute(query.with_for_update() if lock else query).one_or_none()
    if row is None:
        raise ApprovalNotFound
    return row.updated_at if row.status == "open" else None


def _approval(connection: Connection, approval_id: UUID, *, lock: bool) -> Approval:
    query = select(*view_columns).where(approvals.c.id == approval_id)
    row = connection.execute(query.with_for_update() if lock else query).mappings().one_or_none()
    if row is None:
        raise ApprovalNotFound
    return Approval.model_validate(row)


def create_approval(engine: Engine, incident_id: UUID, actor: str, trace: UUID) -> ApprovalView:
    try:
        with engine.begin() as connection:
            version = _incident_version(connection, incident_id, lock=True)
            if version is None:
                raise ApprovalConflict("incident_not_eligible")
            now = connection.scalar(select(func.clock_timestamp()))
            row = connection.execute(approvals.insert().values(
                id=uuid4(),
                incident_id=incident_id,
                binding=simulation_binding(incident_id, version).model_dump(mode="json"),
                rationale="Review simulated account-session containment for this lab incident.",
                expected_impact="Approval record only. The target and session are synthetic.",
                requested_by=actor,
                request_correlation_id=trace,
                created_at=now,
                expires_at=now + APPROVAL_LIFETIME,
            ).returning(*view_columns)).mappings().one()
            return ApprovalView(**row, status="pending")
    except SQLAlchemyError:
        raise ApprovalStorageUnavailable from None


def read_approval(engine: Engine, approval_id: UUID) -> ApprovalView:
    try:
        with engine.connect() as connection:
            approval = _approval(connection, approval_id, lock=False)
            version = _incident_version(connection, approval.binding.preconditions.incident_id, lock=False)
            now = connection.scalar(select(func.clock_timestamp()))
            return ApprovalView(**approval.model_dump(), status=approval_status(approval, now, version))
    except SQLAlchemyError:
        raise ApprovalStorageUnavailable from None


def decide_approval(
    engine: Engine, approval_id: UUID, request: ApprovalDecision, actor: str, trace: UUID,
) -> ApprovalView:
    try:
        with engine.begin() as connection:
            approval = _approval(connection, approval_id, lock=True)
            if actor == approval.requested_by:
                raise ApprovalPermissionDenied
            version = _incident_version(connection, approval.binding.preconditions.incident_id, lock=True)
            now = connection.scalar(select(func.clock_timestamp()))
            require_pending(approval, request, now, version)
            row = connection.execute(approvals.update().where(approvals.c.id == approval_id).values(
                decision=request.decision, decided_by=actor, decided_at=now, decision_correlation_id=trace,
            ).returning(*view_columns)).mappings().one()
            return ApprovalView(**row, status=request.decision)
    except SQLAlchemyError:
        raise ApprovalStorageUnavailable from None
