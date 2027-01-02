import logging
from uuid import UUID, uuid4

from fastapi import APIRouter, Request
from fastapi.encoders import jsonable_encoder
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool
from starlette.requests import ClientDisconnect
from starlette.responses import JSONResponse

from tano.modules.audit.application import AuditSink, record_denial
from tano.modules.incidents.api.credentials import AnalystRegistry
from tano.modules.incidents.api.schemas import AssignmentPayload, IncidentUpdatePayload
from tano.modules.incidents.application.lifecycle import (
    IncidentNotFound, IncidentPermissionDenied, IncidentStorageUnavailable, IncidentWriter,
    UnknownAssignee, change_incident,
)
from tano.modules.incidents.domain.lifecycle import CloseIncident, IncidentClosed, IncidentPermission

MAX_INCIDENT_BYTES = 16 * 1024
logger = logging.getLogger(__name__)


def incident_router(
    registry: AnalystRegistry, write_incident: IncidentWriter, audit_denial: AuditSink | None = None,
) -> APIRouter:
    router = APIRouter(prefix="/api/v1/incidents")

    async def mutate(
        request: Request,
        incident_id: str,
        permission: IncidentPermission,
        schema: type[AssignmentPayload] | type[IncidentUpdatePayload] | None,
    ) -> JSONResponse:
        correlation_id = uuid4()
        headers = {"X-Correlation-ID": str(correlation_id)}
        actor = registry.authenticate(request.headers.getlist("authorization"))
        identity = None

        async def reject(status: int, error: str) -> JSONResponse:
            logger.warning(
                "Incident mutation rejected actor=%s permission=%s reason=%s correlation_id=%s",
                actor.id if actor else "-", permission, error, correlation_id,
            )
            await run_in_threadpool(
                record_denial, audit_denial, "analyst" if actor else "anonymous", actor.id if actor else "anonymous",
                permission, "incident", identity, correlation_id, status,
            )
            return JSONResponse(
                {"error": error, "correlation_id": str(correlation_id)},
                status_code=status,
                headers=headers,
            )

        if actor is None:
            headers["WWW-Authenticate"] = "Bearer"
            return await reject(401, "unauthorized")
        if permission not in actor.permissions:
            return await reject(403, "incident_permission_denied")

        try:
            identity = UUID(incident_id)
        except ValueError:
            return await reject(422, "invalid_incident_id")

        if schema is not None:
            content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
            if content_type != "application/json":
                return await reject(415, "unsupported_media_type")

        body = bytearray()
        try:
            async for chunk in request.stream():
                if len(body) + len(chunk) > MAX_INCIDENT_BYTES:
                    return await reject(413, "incident_request_too_large")
                body.extend(chunk)
        except ClientDisconnect:
            return await reject(400, "incomplete_request")

        try:
            if schema is None:
                if body:
                    return await reject(422, "unexpected_close_body")
                command = CloseIncident()
            else:
                command = schema.model_validate_json(body).command()

            updated = await run_in_threadpool(
                change_incident, actor, identity, command, correlation_id,
                analyst_ids=registry.analyst_ids, write_incident=write_incident,
            )
        except ValidationError:
            return await reject(422, "invalid_incident_change")
        except IncidentPermissionDenied:
            return await reject(403, "incident_permission_denied")
        except UnknownAssignee:
            return await reject(422, "unknown_assignee")
        except IncidentNotFound:
            return await reject(404, "incident_not_found")
        except IncidentClosed:
            return await reject(409, "incident_closed")
        except IncidentStorageUnavailable:
            return await reject(503, "incident_storage_unavailable")

        return JSONResponse(jsonable_encoder(updated), headers=headers)

    @router.put("/{incident_id}/assignment")
    async def assign(request: Request, incident_id: str) -> JSONResponse:
        return await mutate(request, incident_id, "incident:assign", AssignmentPayload)

    @router.patch("/{incident_id}")
    async def update(request: Request, incident_id: str) -> JSONResponse:
        return await mutate(request, incident_id, "incident:update", IncidentUpdatePayload)

    @router.post("/{incident_id}/close")
    async def close(request: Request, incident_id: str) -> JSONResponse:
        return await mutate(request, incident_id, "incident:close", None)

    return router
