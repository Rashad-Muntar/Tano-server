import logging
from hmac import compare_digest
from uuid import UUID, uuid4

from fastapi import APIRouter, Request
from pydantic import BaseModel, ValidationError
from starlette.concurrency import run_in_threadpool
from starlette.requests import ClientDisconnect
from starlette.responses import JSONResponse

from tano.modules.audit.application import AuditSink, record_denial
from tano.modules.ingestion.api.schemas import WazuhAlert
from tano.modules.ingestion.application.ingest import (
    EventQueueUnavailable, EventStorageUnavailable, EventWriter,
)

MAX_ALERT_BYTES = 64 * 1024
logger = logging.getLogger(__name__)


class AlertReceipt(BaseModel):
    event_id: UUID
    created: bool


def wazuh_router(token: bytes, write_event: EventWriter, audit_denial: AuditSink | None = None) -> APIRouter:
    router = APIRouter()

    @router.post("/api/v1/ingestion/wazuh/alerts", response_model=AlertReceipt, status_code=201)
    async def ingest_alert(request: Request) -> JSONResponse:
        correlation_id = uuid4()
        headers = {"X-Correlation-ID": str(correlation_id)}
        authenticated = False

        async def reject(status: int, error: str) -> JSONResponse:
            logger.warning("Wazuh ingestion rejected: %s correlation_id=%s", error, correlation_id)
            await run_in_threadpool(
                record_denial, audit_denial, "service" if authenticated else "anonymous",
                "wazuh" if authenticated else "anonymous", "ingestion.receive", "event",
                None, correlation_id, status,
            )
            return JSONResponse(
                {"error": error, "correlation_id": str(correlation_id)},
                status_code=status,
                headers=headers,
            )

        authorization = request.headers.getlist("authorization")
        scheme, _, credential = authorization[0].partition(" ") if len(authorization) == 1 else ("", "", "")
        if scheme.lower() != "bearer" or not compare_digest(credential.encode("utf-8"), token):
            headers["WWW-Authenticate"] = "Bearer"
            return await reject(401, "unauthorized")
        authenticated = True

        media_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        if media_type != "application/json":
            return await reject(415, "unsupported_media_type")

        body = bytearray()
        try:
            async for chunk in request.stream():
                if len(body) + len(chunk) > MAX_ALERT_BYTES:
                    return await reject(413, "alert_too_large")
                body.extend(chunk)
        except ClientDisconnect:
            return await reject(400, "incomplete_request")

        raw = bytes(body)
        try:
            alert = WazuhAlert.model_validate_json(raw)
        except ValidationError:
            return await reject(422, "invalid_or_unsupported_alert")

        try:
            receipt = await run_in_threadpool(write_event, alert.normalized(), raw, correlation_id)
        except EventStorageUnavailable:
            return await reject(503, "event_storage_unavailable")
        except EventQueueUnavailable:
            return await reject(503, "event_saved_queue_unavailable")

        return JSONResponse(
            AlertReceipt(event_id=receipt.event_id, created=receipt.created).model_dump(mode="json"),
            status_code=201 if receipt.created else 200,
            headers=headers,
        )

    return router
