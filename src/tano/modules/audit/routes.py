from collections.abc import Callable
from uuid import UUID, uuid4

from fastapi import APIRouter, Request
from starlette.responses import JSONResponse

from tano.modules.audit.application import AuditEntry, AuditSink, AuditUnavailable, record_denial
from tano.modules.incidents.application.lifecycle import Analyst


def audit_router(
    authenticate: Callable[[list[str]], Analyst | None],
    read: Callable[[int, UUID | None], list[AuditEntry]],
    audit_denial: AuditSink,
) -> APIRouter:
    router = APIRouter()

    @router.get("/api/v1/audit-events")
    def get_events(request: Request, limit: str = "50", correlation_id: str | None = None) -> JSONResponse:
        trace = uuid4()
        headers = {"X-Correlation-ID": str(trace)}
        actor = authenticate(request.headers.getlist("authorization"))

        def reject(status: int, error: str) -> JSONResponse:
            record_denial(
                audit_denial, "analyst" if actor else "anonymous", actor.id if actor else "anonymous",
                "audit.read", "audit", None, trace, status,
            )
            return JSONResponse({"error": error, "correlation_id": str(trace)}, status_code=status, headers=headers)

        if actor is None:
            headers["WWW-Authenticate"] = "Bearer"
            return reject(401, "unauthorized")
        if "audit:read" not in actor.permissions:
            return reject(403, "audit_permission_denied")
        try:
            if len(limit) > 3 or not 1 <= int(limit) <= 100:
                raise ValueError
            selected_trace = UUID(correlation_id) if correlation_id is not None else None
        except ValueError:
            return reject(422, "invalid_audit_query")
        try:
            events = read(int(limit), selected_trace)
        except AuditUnavailable:
            return reject(503, "audit_storage_unavailable")
        return JSONResponse({"events": [event.model_dump(mode="json") for event in events]}, headers=headers)

    return router
