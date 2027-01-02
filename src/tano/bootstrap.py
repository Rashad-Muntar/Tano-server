import os
import re
from functools import partial
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.encoders import jsonable_encoder
from starlette.responses import JSONResponse
from sqlalchemy import Engine, create_engine
from sqlalchemy.engine import URL, make_url
from sqlalchemy.exc import ArgumentError

from tano.messaging import create_broker, enqueue_event, enqueue_investigation, queue_depth
from tano.modules.audit.postgres import append_event, persist_denial, read_events
from tano.modules.audit.routes import audit_router
from tano.modules.incidents.api.credentials import load_analysts
from tano.modules.incidents.api.routes import incident_read_router, incident_router
from tano.modules.incidents.infrastructure.postgres import list_incidents, mutate_incident, read_incident
from tano.modules.ingestion.api.routes import wazuh_router
from tano.modules.ingestion.application.ingest import ingest_and_schedule
from tano.modules.ingestion.infrastructure.postgres import store_event
from tano.modules.investigation.api.routes import investigation_router
from tano.modules.investigation.infrastructure.postgres import (
    dashboard_metrics, read_investigation, retry_investigation, start_investigation,
)
from tano.modules.observability.metrics import metrics_router
from tano.modules.playbooks.api.routes import approval_router
from tano.modules.playbooks.infrastructure.postgres import (
    create_approval, decide_approval, execute_simulation, list_approvals, read_approval, reconcile_simulation,
)


def database_url(path: str) -> URL:
    try:
        url = make_url(Path(path).read_text(encoding="utf-8").strip())
    except (OSError, ValueError, ArgumentError):
        raise RuntimeError("Could not load PostgreSQL connection settings") from None
    if url.drivername != "postgresql+psycopg" or not url.database:
        raise RuntimeError("PostgreSQL settings must use the psycopg driver and specify a database")
    return url


def database_engine(path: str) -> Engine:
    return create_engine(
        database_url(path),
        isolation_level="READ COMMITTED",
        pool_pre_ping=True,
        pool_timeout=3,
        hide_parameters=True,
        connect_args={"connect_timeout": 3, "options": "-c statement_timeout=10000"},
    )


def configure_ingestion(app: FastAPI) -> None:
    token_file = os.getenv("TANO_WAZUH_TOKEN_FILE")
    url_file = os.getenv("TANO_DATABASE_URL_FILE")
    if not token_file and not url_file:
        return
    if not token_file or not url_file:
        raise RuntimeError("Wazuh ingestion requires both the token and database URL files")

    try:
        token = Path(token_file).read_bytes().strip()
    except OSError:
        raise RuntimeError("Could not read the Wazuh token file") from None
    if not re.fullmatch(rb"[A-Za-z0-9_-]{32,128}", token):
        raise RuntimeError("Use a Wazuh token with 32–128 URL-safe characters")

    engine = database_engine(url_file)
    broker = create_broker()
    write_event = partial(
        ingest_and_schedule,
        write_event=partial(store_event, engine, audit=append_event),
        schedule=partial(enqueue_event, broker),
    )
    app.include_router(wazuh_router(token, write_event, partial(persist_denial, engine)))


def configure_incidents(app: FastAPI) -> None:
    analyst_file = os.getenv("TANO_ANALYSTS_FILE")
    url_file = os.getenv("TANO_INCIDENT_DATABASE_URL_FILE")
    if not analyst_file and not url_file:
        return
    if not analyst_file or not url_file:
        raise RuntimeError("Incident changes require both analyst and incident database settings")

    wazuh_file = os.getenv("TANO_WAZUH_TOKEN_FILE")
    wazuh_token = Path(wazuh_file).read_bytes().strip() if wazuh_file else None
    registry = load_analysts(analyst_file, wazuh_token)
    engine = database_engine(url_file)
    audit_denial = partial(persist_denial, engine)
    app.include_router(audit_router(registry.authenticate, partial(read_events, engine), audit_denial))
    app.include_router(incident_router(registry, partial(mutate_incident, engine, audit=append_event), audit_denial))
    app.include_router(incident_read_router(
        registry, partial(list_incidents, engine), partial(read_incident, engine), audit_denial,
    ))
    simulation_enabled = os.getenv("TANO_SIMULATION_EXECUTION_ENABLED") == "true"
    app.include_router(approval_router(
        registry.authenticate, partial(create_approval, engine, audit=append_event), partial(read_approval, engine),
        partial(decide_approval, engine, audit=append_event),
        partial(
            execute_simulation, engine,
            enabled=simulation_enabled,
            authorized_approvers=registry.ids_with_permission("approval:decide"),
            audit=append_event,
            audit_failure=audit_denial,
        ),
        audit_denial, list_requests=partial(list_approvals, engine),
        reconcile=partial(reconcile_simulation, engine, audit=append_event),
    ))
    broker = create_broker()
    app.include_router(investigation_router(
        registry.authenticate, partial(start_investigation, engine, audit=append_event),
        partial(read_investigation, engine), partial(enqueue_investigation, broker),
        audit_denial, retry=partial(retry_investigation, engine, audit=append_event),
    ))

    metrics_token_file = os.getenv("TANO_METRICS_TOKEN_FILE")
    if metrics_token_file:
        app.include_router(metrics_router(
            metrics_token_file, partial(dashboard_metrics, engine), partial(queue_depth, broker),
            lambda token: token == wazuh_token or registry.authenticate(["Bearer " + token.decode("ascii")]) is not None,
        ))

    @app.get("/api/v1/dashboard-health")
    def dashboard_health(request: Request) -> JSONResponse:
        actor = registry.authenticate(request.headers.getlist("authorization"))
        if actor is None:
            raise HTTPException(401, "unauthorized", headers={"WWW-Authenticate": "Bearer"})
        if not actor.permissions.intersection({"incident:read", "approval:decide", "audit:read"}):
            raise HTTPException(403, "dashboard_permission_denied")
        depth = queue_depth(broker)
        status = {
            **dashboard_metrics(engine),
            "redis": "reachable" if depth is not None else "unavailable",
            "queue_depth": depth,
            "simulation_enabled": simulation_enabled,
        }
        return JSONResponse(jsonable_encoder(status), headers={"Cache-Control": "no-store"})
