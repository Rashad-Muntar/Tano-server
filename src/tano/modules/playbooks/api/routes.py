import logging
from collections.abc import Callable
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.encoders import jsonable_encoder
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool
from starlette.requests import ClientDisconnect
from starlette.responses import JSONResponse

from tano.modules.audit.application import AuditAction, AuditSink, record_denial
from tano.modules.incidents.application.lifecycle import Analyst
from tano.modules.playbooks.application.approvals import (
    ApprovalConflict, ApprovalDecision, ApprovalNotFound, ApprovalPermissionDenied,
    ApprovalStorageUnavailable, ApprovalView,
)
from tano.modules.playbooks.application.execution import (
    ExecutionConflict, ExecutionPermissionDenied, ExecutionRequest, ExecutionStorageUnavailable,
    SimulationExecution,
)

MAX_APPROVAL_BYTES = 4096
logger = logging.getLogger(__name__)


def approval_router(
    authenticate: Callable[[list[str]], Analyst | None],
    create: Callable[[UUID, str, UUID], ApprovalView],
    read: Callable[[UUID], ApprovalView],
    decide: Callable[[UUID, ApprovalDecision, str, UUID], ApprovalView],
    execute: Callable[[UUID, ExecutionRequest, Analyst, UUID], SimulationExecution],
    audit_denial: AuditSink | None = None,
    *, list_requests: Callable[[str | None, int], dict] | None = None,
    reconcile: Callable[[UUID, ExecutionRequest, Analyst, UUID], SimulationExecution] | None = None,
) -> APIRouter:
    router = APIRouter(prefix="/api/v1")

    async def handle(
        request: Request, resource_id: str, operation: Literal["create", "read", "decide", "execute", "reconcile"],
    ) -> JSONResponse:
        trace = uuid4()
        headers = {"X-Correlation-ID": str(trace)}
        actor = authenticate(request.headers.getlist("authorization"))
        identity = None
        permission = {
            "create": "approval:request", "read": "approval:decide",
            "decide": "approval:decide", "execute": "playbook:execute", "reconcile": "playbook:execute",
        }[operation]

        async def reject(status: int, error: str) -> JSONResponse:
            logger.warning(
                "Approval request rejected actor=%s operation=%s reason=%s correlation_id=%s",
                actor.id if actor else "-", operation, error, trace,
            )
            audit_action: AuditAction = {
                "create": "approval.request", "read": "approval.read",
                "decide": "approval.decide", "execute": "response.execute", "reconcile": "response.reconcile",
            }[operation]
            await run_in_threadpool(
                record_denial, audit_denial, "analyst" if actor else "anonymous", actor.id if actor else "anonymous",
                audit_action, "incident" if operation == "create" else "approval", identity, trace, status,
            )
            return JSONResponse(
                {"error": error, "correlation_id": str(trace)}, status_code=status, headers=headers,
            )

        if actor is None:
            headers["WWW-Authenticate"] = "Bearer"
            return await reject(401, "unauthorized")
        if permission not in actor.permissions:
            error = "execution_permission_denied" if permission == "playbook:execute" else "approval_permission_denied"
            return await reject(403, error)
        try:
            identity = UUID(resource_id)
        except ValueError:
            return await reject(422, "invalid_incident_id" if operation == "create" else "invalid_approval_id")

        if operation in ("decide", "execute", "reconcile"):
            media_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
            if media_type != "application/json":
                return await reject(415, "unsupported_media_type")
        body = bytearray()
        if operation != "read":
            try:
                async for chunk in request.stream():
                    if len(body) + len(chunk) > MAX_APPROVAL_BYTES:
                        return await reject(413, "approval_request_too_large")
                    body.extend(chunk)
            except ClientDisconnect:
                return await reject(400, "incomplete_request")

        try:
            if operation == "create":
                if body:
                    return await reject(422, "unexpected_approval_request_body")
                approval = await run_in_threadpool(create, identity, actor.id, trace)
            elif operation == "read":
                approval = await run_in_threadpool(read, identity)
            elif operation == "decide":
                try:
                    command = ApprovalDecision.model_validate_json(body)
                except ValidationError:
                    return await reject(422, "invalid_approval_decision")
                approval = await run_in_threadpool(decide, identity, command, actor.id, trace)
            else:
                try:
                    execution_request = ExecutionRequest.model_validate_json(body)
                except ValidationError:
                    return await reject(422, "invalid_execution_request")
                action = reconcile if operation == "reconcile" else execute
                if action is None:
                    return await reject(404, "reconciliation_unavailable")
                execution = await run_in_threadpool(action, identity, execution_request, actor, trace)
                return JSONResponse(execution.model_dump(mode="json"), headers=headers)
        except ApprovalPermissionDenied:
            return await reject(403, "approval_permission_denied")
        except ExecutionPermissionDenied as error:
            return await reject(403, error.code)
        except ApprovalNotFound:
            return await reject(404, "incident_not_found" if operation == "create" else "approval_not_found")
        except (ApprovalConflict, ExecutionConflict) as error:
            return await reject(409, error.code)
        except ApprovalStorageUnavailable:
            return await reject(503, "approval_storage_unavailable")
        except ExecutionStorageUnavailable:
            return await reject(503, "execution_storage_unavailable")

        status = 201 if operation == "create" else 200
        return JSONResponse(approval.model_dump(mode="json"), status_code=status, headers=headers)

    @router.post("/incidents/{incident_id}/approvals")
    async def request_approval(request: Request, incident_id: str) -> JSONResponse:
        return await handle(request, incident_id, "create")

    if list_requests is not None:
        @router.get("/approvals")
        def approval_history(request: Request, offset: Annotated[int, Query(ge=0, le=10000)] = 0) -> JSONResponse:
            actor = authenticate(request.headers.getlist("authorization"))
            if actor is None or not actor.permissions.intersection({"approval:request", "approval:decide"}):
                status = 403 if actor else 401
                trace = uuid4()
                record_denial(
                    audit_denial, "analyst" if actor else "anonymous", actor.id if actor else "anonymous",
                    "approval.read", "approval", None, trace, status,
                )
                headers = {"X-Correlation-ID": str(trace)}
                if actor is None:
                    headers["WWW-Authenticate"] = "Bearer"
                raise HTTPException(status, "approval_permission_denied" if actor else "unauthorized", headers=headers)
            requester = None if "approval:decide" in actor.permissions else actor.id
            try:
                result = list_requests(requester, offset)
            except ApprovalStorageUnavailable:
                raise HTTPException(503, "approval_storage_unavailable") from None
            return JSONResponse(jsonable_encoder(result), headers={"Cache-Control": "no-store"})

    @router.get("/approvals/{approval_id}")
    async def get_approval(request: Request, approval_id: str) -> JSONResponse:
        return await handle(request, approval_id, "read")

    @router.post("/approvals/{approval_id}/decision")
    async def record_decision(request: Request, approval_id: str) -> JSONResponse:
        return await handle(request, approval_id, "decide")

    @router.post("/approvals/{approval_id}/execute")
    async def run_simulator(request: Request, approval_id: str) -> JSONResponse:
        return await handle(request, approval_id, "execute")

    if reconcile is not None:
        @router.post("/approvals/{approval_id}/reconcile")
        async def reconcile_action(request: Request, approval_id: str) -> JSONResponse:
            return await handle(request, approval_id, "reconcile")

    return router
