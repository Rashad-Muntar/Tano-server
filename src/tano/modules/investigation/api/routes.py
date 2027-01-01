import logging
from collections.abc import Callable
from uuid import UUID, uuid4

from fastapi import APIRouter, Request
from fastapi.encoders import jsonable_encoder
from starlette.responses import JSONResponse

from tano.modules.audit.application import AuditSink, record_denial
from tano.modules.incidents.application.lifecycle import Analyst, AnalystPermission
from tano.modules.ingestion.application.ingest import EventQueueUnavailable
from tano.modules.investigation.application.workflow import (
    Investigation, InvestigationIneligible, InvestigationNotFound, InvestigationRetryConflict, InvestigationUnavailable,
)

logger = logging.getLogger(__name__)


def investigation_router(
    authenticate: Callable[[list[str]], Analyst | None],
    start: Callable[[UUID, str, UUID], Investigation],
    read: Callable[[UUID], Investigation],
    schedule: Callable[[UUID], None],
    audit_denial: AuditSink | None = None,
    *, retry: Callable[[UUID, str, UUID], Investigation] | None = None,
) -> APIRouter:
    router = APIRouter(prefix="/api/v1/incidents")

    def handle(request: Request, incident_id: str, permission: AnalystPermission, *, recover: bool = False) -> JSONResponse:
        trace = uuid4()
        headers = {"X-Correlation-ID": str(trace)}
        actor = authenticate(request.headers.getlist("authorization"))
        identity = None

        def reject(status: int, error: str) -> JSONResponse:
            logger.warning(
                "Investigation request rejected actor=%s permission=%s reason=%s correlation_id=%s",
                actor.id if actor else "-", permission, error, trace,
            )
            record_denial(
                audit_denial, "analyst" if actor else "anonymous", actor.id if actor else "anonymous",
                "investigation.retry" if recover else permission, "incident", identity, trace, status,
            )
            return JSONResponse(
                {"error": error, "correlation_id": str(trace)}, status_code=status, headers=headers,
            )

        if actor is None:
            headers["WWW-Authenticate"] = "Bearer"
            return reject(401, "unauthorized")
        if permission not in actor.permissions:
            return reject(403, "investigation_permission_denied")
        try:
            identity = UUID(incident_id)
        except ValueError:
            return reject(422, "invalid_incident_id")

        try:
            if permission == "investigation:read":
                run = read(identity)
                return JSONResponse({**jsonable_encoder(run), "retryable": run.retryable}, headers=headers)

            operation = retry if recover else start
            if operation is None:
                return reject(404, "recovery_unavailable")
            run = operation(identity, actor.id, trace)
            receipt = {"id": str(run.id), "incident_id": str(run.incident_id), "status": run.status}
            if run.status in {"queued", "running"}:
                schedule(run.id)
                return JSONResponse(receipt, status_code=202, headers=headers)
            return JSONResponse(receipt, headers=headers)
        except InvestigationNotFound:
            return reject(404, "investigation_not_found")
        except InvestigationIneligible:
            return reject(409, "incident_not_eligible")
        except InvestigationRetryConflict:
            return reject(409, "investigation_not_retryable")
        except InvestigationUnavailable:
            return reject(503, "investigation_storage_unavailable")
        except EventQueueUnavailable:
            return reject(503, "investigation_saved_queue_unavailable")

    @router.post("/{incident_id}/investigations")
    def request_investigation(request: Request, incident_id: str) -> JSONResponse:
        return handle(request, incident_id, "investigation:start")

    if retry is not None:
        @router.post("/{incident_id}/investigations/retry")
        def recover_investigation(request: Request, incident_id: str) -> JSONResponse:
            return handle(request, incident_id, "investigation:start", recover=True)

    @router.get("/{incident_id}/investigations")
    def get_investigation(request: Request, incident_id: str) -> JSONResponse:
        return handle(request, incident_id, "investigation:read")

    return router
