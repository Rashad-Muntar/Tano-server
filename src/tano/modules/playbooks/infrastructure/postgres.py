from collections.abc import Set
from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    CheckConstraint, Column, Connection, DateTime, Engine, ForeignKey, String, Table, Uuid,
    func, select,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.exc import SQLAlchemyError

from tano.infrastructure.database import metadata
from tano.modules.audit.application import AuditEvent, AuditSink, AuditWriter, emit
from tano.modules.incidents.application.lifecycle import Analyst
from tano.modules.playbooks.application.approvals import (
    APPROVAL_LIFETIME, Approval, ApprovalConflict, ApprovalDecision, ApprovalNotFound,
    ApprovalPermissionDenied, ApprovalStorageUnavailable, ApprovalView, approval_status,
    require_pending, simulation_binding,
)
from tano.modules.playbooks.application.execution import (
    ExecutionConflict, ExecutionRequest, ExecutionStorageUnavailable, SimulationExecution, VerificationStatus,
    require_executable_approval, require_execution_access,
)
from tano.modules.playbooks.infrastructure.simulator import contain_demo_session, verify_demo_session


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


class SimulatorWriteUnavailable(ExecutionStorageUnavailable):
    """The simulator transaction was rolled back."""


response_actions = Table(
    "response_actions",
    metadata,
    Column("id", Uuid, primary_key=True),
    Column("approval_id", Uuid, ForeignKey("approvals.id"), unique=True, nullable=False),
    Column("incident_id", Uuid, ForeignKey("incidents.id"), unique=True, nullable=False),
    Column("executed_by", String(64), nullable=False),
    Column("correlation_id", Uuid, nullable=False),
    Column("status", String(16), nullable=False),
    Column("verification_status", String(16), nullable=False),
    Column("verification_checked_at", DateTime(timezone=True)),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("finished_at", DateTime(timezone=True)),
    CheckConstraint(
        "(status = 'running' AND finished_at IS NULL) OR "
        "(status = 'succeeded' AND finished_at IS NOT NULL AND finished_at >= created_at)",
        name="ck_response_actions_status",
    ),
    CheckConstraint(
        "verification_status IN ('verified', 'failed', 'unavailable') AND "
        "((verification_status = 'unavailable' AND verification_checked_at IS NULL) OR "
        "(verification_checked_at IS NOT NULL AND status = 'succeeded' "
        "AND verification_checked_at >= finished_at))",
        name="ck_response_actions_verification",
    ),
)


def _incident_version(connection: Connection, incident_id: UUID, *, lock: bool) -> datetime | None:
    incidents = metadata.tables["incidents"]
    query = select(incidents.c.status, incidents.c.updated_at).where(incidents.c.id == incident_id)
    row = connection.execute(query.with_for_update() if lock else query).one_or_none()
    if row is None:
        raise ApprovalNotFound
    return row.updated_at if row.status == "open" else None


def _approval(connection: Connection, approval_id: UUID, *, lock: bool) -> Approval:
    query = select(*view_columns, approvals.c.incident_id).where(approvals.c.id == approval_id)
    row = connection.execute(query.with_for_update() if lock else query).mappings().one_or_none()
    if row is None:
        raise ApprovalNotFound
    approval = Approval.model_validate({column.key: row[column.key] for column in view_columns})
    if approval.binding.preconditions.incident_id != row["incident_id"]:
        raise ApprovalConflict("approval_invalidated")
    return approval


def create_approval(
    engine: Engine, incident_id: UUID, actor: str, trace: UUID, *, audit: AuditWriter | None = None,
) -> ApprovalView:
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
                expected_impact="Execution changes only this incident's synthetic demo session.",
                requested_by=actor,
                request_correlation_id=trace,
                created_at=now,
                expires_at=now + APPROVAL_LIFETIME,
            ).returning(*view_columns)).mappings().one()
            emit(audit, connection, "analyst", actor, "approval.request", "approval",
                 row["id"], trace, "accepted")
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


def list_approvals(engine: Engine, requester: str | None, offset: int) -> dict:
    incidents = metadata.tables["incidents"]
    execution_columns = (
        response_actions.c.status.label("execution_status"), response_actions.c.executed_by,
        response_actions.c.finished_at, response_actions.c.verification_status,
        response_actions.c.correlation_id.label("execution_correlation_id"),
    )
    query = (
        select(
            *view_columns, approvals.c.incident_id, incidents.c.status.label("incident_status"),
            incidents.c.updated_at, func.statement_timestamp().label("observed_at"), *execution_columns,
        )
        .select_from(approvals.join(incidents).outerjoin(response_actions, response_actions.c.approval_id == approvals.c.id))
        .order_by(approvals.c.created_at.desc(), approvals.c.id.desc()).offset(offset).limit(51)
    )
    if requester is not None:
        query = query.where(approvals.c.requested_by == requester)
    try:
        with engine.connect() as connection:
            rows = connection.execute(query).mappings().all()
            entries = []
            for row in rows[:50]:
                approval = Approval.model_validate({column.key: row[column.key] for column in view_columns})
                valid_incident = approval.binding.preconditions.incident_id == row["incident_id"]
                version = row["updated_at"] if row["incident_status"] == "open" and valid_incident else None
                entries.append({
                    **approval.model_dump(),
                    "status": approval_status(approval, row["observed_at"], version),
                    "execution": {column.key: row[column.key] for column in execution_columns}
                    if row["executed_by"] is not None else None,
                })
            return {"approvals": entries, "has_more": len(rows) > 50}
    except SQLAlchemyError:
        raise ApprovalStorageUnavailable from None


def decide_approval(
    engine: Engine, approval_id: UUID, request: ApprovalDecision, actor: str, trace: UUID,
    *, audit: AuditWriter | None = None,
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
            emit(audit, connection, "analyst", actor, "approval.decide", "approval",
                 approval_id, trace, request.decision)
            return ApprovalView(**row, status=request.decision)
    except SQLAlchemyError:
        raise ApprovalStorageUnavailable from None


def execute_simulation(
    engine: Engine,
    approval_id: UUID,
    request: ExecutionRequest,
    actor: Analyst,
    trace: UUID,
    *,
    enabled: bool,
    authorized_approvers: Set[str],
    audit: AuditWriter | None = None,
    audit_failure: AuditSink | None = None,
) -> SimulationExecution:
    require_execution_access(actor, enabled)
    try:
        with engine.begin() as connection:
            execution = _execute_once(connection, approval_id, request, actor.id, trace, authorized_approvers, audit)
        if execution.verification_checked_at is not None:
            return execution
        with engine.begin() as connection:
            return _verify_once(connection, execution.id, audit)
    except SimulatorWriteUnavailable:
        if audit_failure is not None:
            audit_failure(AuditEvent(
                actor_type="service", actor_id="lab-simulator", action="tool.simulator_write",
                resource_type="approval", resource_id=approval_id, correlation_id=trace, outcome="failed",
            ))
        raise ExecutionStorageUnavailable from None
    except SQLAlchemyError:
        raise ExecutionStorageUnavailable from None


def reconcile_simulation(
    engine: Engine, approval_id: UUID, request: ExecutionRequest, actor: Analyst, trace: UUID,
    *, audit: AuditWriter | None = None,
) -> SimulationExecution:
    if "playbook:execute" not in actor.permissions:
        raise ExecutionPermissionDenied("execution_permission_denied")
    try:
        with engine.begin() as connection:
            # Serialize with an in-flight execution before interpreting an absent receipt.
            approval = _approval(connection, approval_id, lock=True)
            if request.binding != approval.binding:
                raise ExecutionConflict("approval_binding_mismatch")
            row = connection.execute(select(response_actions).where(
                response_actions.c.approval_id == approval_id,
            )).mappings().one_or_none()
            if row is None:
                raise ExecutionConflict("simulation_execution_not_recorded")
            if row["status"] != "succeeded":
                raise ExecutionConflict("simulation_outcome_unconfirmed")
            execution = _verify_once(connection, row["id"], audit, reconcile_trace=trace)
            emit(audit, connection, "analyst", actor.id, "response.reconcile", "execution",
                 execution.id, trace, execution.verification_status)
            return execution
    except SQLAlchemyError:
        raise ExecutionStorageUnavailable from None


def _execute_once(
    connection: Connection,
    approval_id: UUID,
    request: ExecutionRequest,
    actor: str,
    trace: UUID,
    authorized_approvers: Set[str],
    audit: AuditWriter | None,
) -> SimulationExecution:
    approval = _approval(connection, approval_id, lock=True)
    incident_id = approval.binding.preconditions.incident_id
    version = _incident_version(connection, incident_id, lock=True)
    now = connection.scalar(select(func.clock_timestamp()))
    require_executable_approval(approval, request, now, version, authorized_approvers)

    previous = connection.execute(select(response_actions).where(
        response_actions.c.incident_id == incident_id,
    )).mappings().one_or_none()
    if previous is not None:
        if previous["approval_id"] != approval_id:
            raise ExecutionConflict("simulation_already_contained")
        if previous["status"] != "succeeded":
            raise ExecutionConflict("simulation_outcome_unconfirmed")
        emit(audit, connection, "analyst", actor, "response.execute", "execution",
             previous["id"], trace, "replayed")
        return SimulationExecution.model_validate(previous)

    execution_id = uuid4()
    connection.execute(response_actions.insert().values(
        id=execution_id, approval_id=approval_id, incident_id=incident_id, executed_by=actor,
        correlation_id=trace, status="running", verification_status="unavailable", created_at=now,
    ))
    try:
        contain_demo_session(connection, incident_id, execution_id)
    except SQLAlchemyError:
        raise SimulatorWriteUnavailable from None
    outcome = connection.execute(response_actions.update().where(
        response_actions.c.id == execution_id,
    ).values(
        status="succeeded", finished_at=func.greatest(response_actions.c.created_at, func.clock_timestamp()),
    ).returning(*response_actions.c)).mappings().one()
    emit(audit, connection, "service", "lab-simulator", "tool.simulator_write", "execution",
         execution_id, trace, "succeeded")
    emit(audit, connection, "analyst", actor, "response.execute", "execution",
         execution_id, trace, "succeeded")
    return SimulationExecution.model_validate(outcome)


def _verify_once(
    connection: Connection, execution_id: UUID, audit: AuditWriter | None, *, reconcile_trace: UUID | None = None,
) -> SimulationExecution:
    row = connection.execute(select(response_actions).where(
        response_actions.c.id == execution_id,
    ).with_for_update()).mappings().one()
    execution = SimulationExecution.model_validate(row)
    if execution.verification_checked_at is not None and (
        reconcile_trace is None or execution.verification_status != "unavailable"
    ):
        return execution

    status: VerificationStatus
    try:
        with connection.begin_nested():
            matched = verify_demo_session(connection, execution.incident_id, execution.id)
        status = "verified" if matched else "failed"
    except SQLAlchemyError:
        status = "unavailable"

    outcome = connection.execute(response_actions.update().where(
        response_actions.c.id == execution.id,
    ).values(
        verification_status=status,
        verification_checked_at=func.greatest(response_actions.c.finished_at, func.clock_timestamp()),
    ).returning(*response_actions.c)).mappings().one()
    trace = reconcile_trace or execution.correlation_id
    emit(audit, connection, "service", "lab-simulator", "tool.simulator_read", "execution",
         execution.id, trace, status)
    emit(audit, connection, "service", "lab-simulator", "response.verify", "execution",
         execution.id, trace, status)
    return SimulationExecution.model_validate(outcome)
