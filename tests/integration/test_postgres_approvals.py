import json
import os
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from datetime import datetime, timedelta
from pathlib import Path
from threading import Barrier
from uuid import UUID, uuid4

import pytest
from alembic import command
from alembic.config import Config
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, select, text

from tano import bootstrap
from tano.modules.incidents.infrastructure.postgres import incidents
from tano.modules.playbooks.infrastructure.postgres import approvals

REQUESTER = {"Authorization": f"Bearer {'a' * 64}"}
REVIEWER = {"Authorization": f"Bearer {'b' * 64}"}
READER = {"Authorization": f"Bearer {'c' * 64}"}


@pytest.fixture
def lab(tmp_path, monkeypatch):
    if os.getenv("TANO_RUN_POSTGRES_TEST") != "1":
        pytest.skip("Dedicated lab PostgreSQL required")

    root = Path(__file__).parents[2]
    url = bootstrap.database_url(os.environ["TANO_DATABASE_URL_FILE"]).set(database="tano_test")
    settings = tmp_path / "database-url"
    settings.write_text(url.render_as_string(hide_password=False), encoding="utf-8")
    monkeypatch.setenv("TANO_DATABASE_URL_FILE", str(settings))
    command.upgrade(Config(str(root / "alembic.ini")), "head")

    analyst_settings = tmp_path / "analysts.json"
    analyst_settings.write_text(json.dumps({"analysts": [
        {"id": "requester", "token": "a" * 64, "permissions": [
            "approval:request", "approval:decide", "incident:close",
        ]},
        {"id": "reviewer", "token": "b" * 64, "permissions": ["approval:decide"]},
        {"id": "reader", "token": "c" * 64, "permissions": ["investigation:read"]},
    ]}), encoding="utf-8")
    broker_settings = tmp_path / "broker-url"
    broker_settings.write_text("redis://:test-only@localhost:6379/0", encoding="utf-8")
    monkeypatch.setenv("TANO_BROKER_URL_FILE", str(broker_settings))
    monkeypatch.setenv("TANO_ANALYSTS_FILE", str(analyst_settings))
    monkeypatch.setenv("TANO_INCIDENT_DATABASE_URL_FILE", str(settings))
    monkeypatch.delenv("TANO_WAZUH_TOKEN_FILE", raising=False)

    owner = create_engine(url, hide_parameters=True)
    analyst = create_engine(url, hide_parameters=True, connect_args={"options": "-c role=tano_incident_api"})
    monkeypatch.setattr(bootstrap, "database_engine", lambda _: analyst)
    app = FastAPI()
    bootstrap.configure_incidents(app)
    try:
        with TestClient(app) as client:
            yield client, owner, analyst
    finally:
        owner.dispose()
        analyst.dispose()


def open_incident(owner):
    identity = uuid4()
    with owner.begin() as connection:
        connection.execute(incidents.insert().values(
            id=identity, source="wazuh", asset_id=str(identity.int)[:16], rule_id="100100",
            window_start=func.clock_timestamp(), title="Synthetic approval test", severity=5,
        ))
    return f"/api/v1/incidents/{identity}"


def request_approval(client, incident_route):
    response = client.post(f"{incident_route}/approvals", headers=REQUESTER)
    assert response.status_code == 201
    proposal = response.json()
    assert proposal["status"] == "pending"
    assert datetime.fromisoformat(proposal["expires_at"]) - datetime.fromisoformat(
        proposal["created_at"]
    ) == timedelta(minutes=15)
    assert proposal["binding"]["target"] == "lab-session-simulator"
    assert proposal["binding"]["action"] == "simulate_account_session_containment"
    return response, f"/api/v1/approvals/{proposal['id']}"


def test_approval_requires_an_independent_authorized_human_and_exact_binding(lab):
    client, owner, analyst = lab
    incident_route = open_incident(owner)
    assert client.post(f"{incident_route}/approvals", headers=REVIEWER).status_code == 403
    assert client.post(f"{incident_route}/approvals", headers=REQUESTER, json={"target": "other"}).status_code == 422
    receipt, approval_route = request_approval(client, incident_route)
    payload = {"decision": "approved", "binding": receipt.json()["binding"]}
    endpoint = f"{approval_route}/decision"

    assert client.post(endpoint, json=payload).status_code == 401
    assert client.post(endpoint, headers=READER, json=payload).status_code == 403
    assert client.get(approval_route, headers=READER).status_code == 403
    assert client.post(endpoint, headers=REQUESTER, json=payload).status_code == 403
    assert client.post(endpoint, headers=REVIEWER, json={"decision": "approved"}).status_code == 422
    assert client.post(
        endpoint, headers={**REVIEWER, "Content-Type": "application/json"}, content=" " * 4097,
    ).status_code == 413
    assert client.post(
        f"/api/v1/approvals/{uuid4()}/decision", headers=REVIEWER, json=payload,
    ).status_code == 404

    for field in ("action", "target", "parameters", "preconditions"):
        mismatch = deepcopy(payload)
        replacement = {"action": "other-action", "target": "other-target",
                       "parameters": {"session_id": "other-session"},
                       "preconditions": {**payload["binding"]["preconditions"], "incident_id": str(uuid4())}}
        mismatch["binding"][field] = replacement[field]
        response = client.post(endpoint, headers=REVIEWER, json=mismatch)
        assert response.status_code == 409 and response.json()["error"] == "approval_binding_mismatch"

    assert client.get(approval_route, headers=REVIEWER).json()["status"] == "pending"
    response = client.post(endpoint, headers=REVIEWER, json=payload)
    assert response.status_code == 200 and response.json()["status"] == "approved"
    assert client.post(endpoint, headers=REVIEWER, json=payload).json()["error"] == "approval_already_decided"

    with owner.connect() as connection:
        row = connection.execute(select(approvals).where(
            approvals.c.id == UUID(receipt.json()["id"])
        )).mappings().one()
    assert row["requested_by"] == "requester" and row["decided_by"] == "reviewer"
    assert row["decision"] == "approved" and row["created_at"] <= row["decided_at"] < row["expires_at"]
    assert str(row["request_correlation_id"]) == receipt.headers["X-Correlation-ID"]
    assert str(row["decision_correlation_id"]) == response.headers["X-Correlation-ID"]
    with analyst.connect() as connection:
        assert not connection.scalar(text(
            "SELECT has_column_privilege(current_user, 'approvals', 'binding', 'UPDATE')"
        ))
    with owner.connect() as connection:
        assert not connection.scalar(text("SELECT has_table_privilege('tano_worker', 'approvals', 'SELECT')"))


def test_expiry_and_incident_changes_block_a_decision(lab):
    client, owner, _ = lab
    incident_route = open_incident(owner)
    expired, expired_route = request_approval(client, incident_route)
    with owner.begin() as connection:
        connection.execute(approvals.update().where(approvals.c.id == UUID(expired.json()["id"])).values(
            created_at=func.clock_timestamp() - text("interval '16 minutes'"),
            expires_at=func.clock_timestamp() - text("interval '1 minute'"),
        ))
    response = client.post(f"{expired_route}/decision", headers=REVIEWER, json={
        "decision": "approved", "binding": expired.json()["binding"],
    })
    assert response.status_code == 409 and response.json()["error"] == "approval_expired"
    expired_record = client.get(expired_route, headers=REVIEWER).json()
    assert expired_record["status"] == "expired" and expired_record["decision"] is None

    invalidated, invalidated_route = request_approval(client, incident_route)
    assert client.post(f"{incident_route}/close", headers=REQUESTER).status_code == 200
    response = client.post(f"{invalidated_route}/decision", headers=REVIEWER, json={
        "decision": "approved", "binding": invalidated.json()["binding"],
    })
    assert response.status_code == 409 and response.json()["error"] == "approval_invalidated"
    assert client.get(invalidated_route, headers=REVIEWER).json()["status"] == "invalidated"
    assert client.post(f"{incident_route}/approvals", headers=REQUESTER).status_code == 409


def test_concurrent_rejections_record_one_terminal_decision(lab):
    client, owner, _ = lab
    receipt, route = request_approval(client, open_incident(owner))
    payload = {"decision": "rejected", "binding": receipt.json()["binding"]}
    barrier = Barrier(2, timeout=10)

    def reject(_):
        barrier.wait()
        return client.post(f"{route}/decision", headers=REVIEWER, json=payload)

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(reject, range(2)))

    assert sorted(response.status_code for response in results) == [200, 409]
    assert client.get(route, headers=REVIEWER).json()["status"] == "rejected"
    replay = client.post(f"{route}/decision", headers=REVIEWER, json={**payload, "decision": "approved"})
    assert replay.status_code == 409 and replay.json()["error"] == "approval_already_decided"
