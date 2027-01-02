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
from sqlalchemy.exc import SQLAlchemyError

from tano import bootstrap
from tano.modules.agents.triage.agent import ModelResult, TriageOutput
from tano.modules.audit.postgres import append_event, audit_events
from tano.modules.incidents.infrastructure.postgres import incident_events
from tano.modules.incidents.infrastructure.postgres import incidents
from tano.modules.ingestion.infrastructure.postgres import security_events
from tano.modules.playbooks.infrastructure import postgres as playbook_store
from tano.modules.playbooks.infrastructure.postgres import approvals, response_actions
from tano.modules.playbooks.infrastructure.simulator import simulated_session_containments, verify_demo_session
from tano.processing import process_event

REQUESTER = {"Authorization": f"Bearer {'a' * 64}"}
REVIEWER = {"Authorization": f"Bearer {'b' * 64}"}
READER = {"Authorization": f"Bearer {'c' * 64}"}
EXECUTOR = {"Authorization": f"Bearer {'d' * 64}"}
AUDITOR = {"Authorization": f"Bearer {'e' * 64}"}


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
            "approval:request", "approval:decide", "incident:read", "incident:close", "incident:update", "investigation:start",
        ]},
        {"id": "reviewer", "token": "b" * 64, "permissions": ["approval:decide"]},
        {"id": "reader", "token": "c" * 64, "permissions": ["investigation:read", "approval:request"]},
        {"id": "executor", "token": "d" * 64, "permissions": ["playbook:execute"]},
        {"id": "auditor", "token": "e" * 64, "permissions": ["audit:read"]},
    ]}), encoding="utf-8")
    broker_settings = tmp_path / "broker-url"
    broker_settings.write_text("redis://:test-only@localhost:6379/0", encoding="utf-8")
    monkeypatch.setenv("TANO_BROKER_URL_FILE", str(broker_settings))
    monkeypatch.setenv("TANO_ANALYSTS_FILE", str(analyst_settings))
    monkeypatch.setenv("TANO_INCIDENT_DATABASE_URL_FILE", str(settings))
    monkeypatch.delenv("TANO_WAZUH_TOKEN_FILE", raising=False)
    monkeypatch.delenv("TANO_SIMULATION_EXECUTION_ENABLED", raising=False)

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


def test_dashboard_reads_normalized_events_and_scoped_approval_history(lab):
    client, owner, _ = lab
    incident_route = open_incident(owner)
    incident_id = UUID(incident_route.rsplit("/", 1)[1])
    event_id = uuid4()
    with owner.begin() as connection:
        asset_id = connection.scalar(select(incidents.c.asset_id).where(incidents.c.id == incident_id))
        connection.execute(security_events.insert().values(
            id=event_id, source="wazuh", source_event_id=str(event_id), event_type="windows.application",
            occurred_at=func.clock_timestamp(), source_alert_at=func.clock_timestamp(), asset_id=asset_id,
            severity=5, schema_version=1, normalized_fields={"rule_id": "100100", "message": "unlisted"},
            raw_payload=b"private fixture payload",
        ))
        connection.execute(incident_events.insert().values(incident_id=incident_id, event_id=event_id))

    listing = client.get("/api/v1/incidents", params={"asset_id": asset_id, "severity": 5, "status": "open"}, headers=REQUESTER)
    assert listing.status_code == 200
    assert [row["id"] for row in listing.json()["incidents"]] == [str(incident_id)]
    detail = client.get(incident_route, headers=REQUESTER)
    assert detail.status_code == 200
    assert detail.json()["evidence"][0]["id"] == str(event_id)
    assert detail.json()["evidence"][0]["rule_id"] == "100100"
    assert "private fixture payload" not in detail.text and "unlisted" not in detail.text

    receipt, route = request_approval(client, incident_route)
    approval_id = receipt.json()["id"]
    history = "/api/v1/approvals"
    scoped = client.get(history, headers=READER)
    assert scoped.status_code == 200
    assert approval_id not in {row["id"] for row in scoped.json()["approvals"]}
    entry = next(row for row in client.get(history, headers=REVIEWER).json()["approvals"] if row["id"] == approval_id)
    assert entry["status"] == "pending" and entry["execution"] is None
    response = client.post(route + "/decision", headers=REVIEWER, json={
        "decision": "rejected", "binding": entry["binding"],
    })
    assert response.status_code == 200
    entry = next(row for row in client.get(history, headers=REVIEWER).json()["approvals"] if row["id"] == approval_id)
    assert entry["status"] == "rejected" and entry["decided_by"] == "reviewer"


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


@pytest.fixture
def executing_lab(lab, monkeypatch):
    _, owner, _ = lab
    monkeypatch.setenv("TANO_SIMULATION_EXECUTION_ENABLED", "true")
    app = FastAPI()
    bootstrap.configure_incidents(app)
    with TestClient(app) as client:
        yield client, owner


def approve(client, route, binding):
    response = client.post(f"{route}/decision", headers=REVIEWER, json={
        "decision": "approved", "binding": binding,
    })
    assert response.status_code == 200


def test_approved_simulation_executes_and_verifies_once_under_concurrent_replay(executing_lab, monkeypatch):
    client, owner = executing_lab
    incident_route = open_incident(owner)
    receipt, route = request_approval(client, incident_route)
    binding = receipt.json()["binding"]
    approve(client, route, binding)
    second, second_route = request_approval(client, incident_route)
    approve(client, second_route, second.json()["binding"])
    barrier = Barrier(2, timeout=10)
    readbacks = []

    def verify_committed_state(connection, incident_id, execution_id):
        readbacks.append(execution_id)
        with owner.connect() as observer:
            assert observer.scalar(select(response_actions.c.status).where(
                response_actions.c.id == execution_id,
            )) == "succeeded"
            assert verify_demo_session(observer, incident_id, execution_id)
            assert not verify_demo_session(observer, incident_id, uuid4())
        return verify_demo_session(connection, incident_id, execution_id)

    monkeypatch.setattr(playbook_store, "verify_demo_session", verify_committed_state)

    def execute(_):
        barrier.wait()
        return client.post(f"{route}/execute", headers=EXECUTOR, json={"binding": binding})

    with ThreadPoolExecutor(max_workers=2) as pool:
        first, replay = list(pool.map(execute, range(2)))
    assert first.status_code == replay.status_code == 200
    executed = first.json()
    assert executed == replay.json()
    assert executed["executed_by"] == "executor" and executed["status"] == "succeeded"
    assert executed["verification_status"] == "verified"
    assert datetime.fromisoformat(executed["verification_checked_at"]) >= datetime.fromisoformat(
        executed["finished_at"]
    )
    assert readbacks == [UUID(executed["id"])]

    second_attempt = client.post(f"{second_route}/execute", headers=EXECUTOR, json={
        "binding": second.json()["binding"],
    })
    assert second_attempt.status_code == 409
    assert second_attempt.json()["error"] == "simulation_already_contained"
    incident_id = UUID(binding["preconditions"]["incident_id"])
    with owner.connect() as connection:
        action = connection.execute(select(response_actions).where(
            response_actions.c.incident_id == incident_id,
        )).mappings().one()
        state = connection.execute(select(simulated_session_containments).where(
            simulated_session_containments.c.incident_id == incident_id,
        )).mappings().one()
    assert state["state"] == "contained" and state["execution_id"] == action["id"] == UUID(executed["id"])
    assert action["approval_id"] == UUID(receipt.json()["id"])
    assert action["correlation_id"] == UUID(executed["correlation_id"])
    assert action["verification_status"] == "verified"
    assert action["verification_checked_at"] == datetime.fromisoformat(executed["verification_checked_at"])


def test_execution_blocks_invalid_approvals_and_changes_no_simulator_state(executing_lab, lab):
    client, owner = executing_lab
    disabled_client, _, _ = lab
    incident_route = open_incident(owner)
    receipt, route = request_approval(client, incident_route)
    binding = receipt.json()["binding"]
    payload = {"binding": binding}
    assert client.post(f"{route}/execute", json=payload).status_code == 401
    assert client.post(f"{route}/execute", headers=REVIEWER, json=payload).status_code == 403
    assert client.post(f"/api/v1/approvals/{uuid4()}/execute", headers=EXECUTOR, json=payload).status_code == 404
    pending = client.post(f"{route}/execute", headers=EXECUTOR, json=payload)
    assert pending.status_code == 409 and pending.json()["error"] == "approval_not_approved"
    assert client.post(f"{route}/decision", headers=REVIEWER, json={
        "decision": "rejected", "binding": binding,
    }).status_code == 200
    rejected = client.post(f"{route}/execute", headers=EXECUTOR, json=payload)
    assert rejected.status_code == 409 and rejected.json()["error"] == "approval_not_approved"

    approved, route = request_approval(client, incident_route)
    binding = approved.json()["binding"]
    payload = {"binding": binding}
    approve(client, route, binding)
    disabled = disabled_client.post(f"{route}/execute", headers=EXECUTOR, json=payload)
    assert disabled.status_code == 403 and disabled.json()["error"] == "simulation_execution_disabled"
    for field in ("action", "target"):
        mismatched = client.post(f"{route}/execute", headers=EXECUTOR, json={
            "binding": {**binding, field: "unregistered"},
        })
        assert mismatched.status_code == 409 and mismatched.json()["error"] == "approval_binding_mismatch"

    with owner.begin() as connection:
        connection.execute(approvals.update().where(approvals.c.id == UUID(approved.json()["id"])).values(
            created_at=func.clock_timestamp() - text("interval '16 minutes'"),
            decided_at=func.clock_timestamp() - text("interval '5 minutes'"),
            expires_at=func.clock_timestamp() - text("interval '1 minute'"),
        ))
    expired = client.post(f"{route}/execute", headers=EXECUTOR, json=payload)
    assert expired.status_code == 409 and expired.json()["error"] == "approval_expired"

    unregistered, route = request_approval(client, incident_route)
    binding = unregistered.json()["binding"]
    approve(client, route, binding)
    changed = {**binding, "target": "unregistered"}
    with owner.begin() as connection:
        connection.execute(approvals.update().where(
            approvals.c.id == UUID(unregistered.json()["id"]),
        ).values(binding=changed))
    denied = client.post(f"{route}/execute", headers=EXECUTOR, json={"binding": changed})
    assert denied.status_code == 409 and denied.json()["error"] == "approval_invalidated"

    stale, route = request_approval(client, incident_route)
    binding = stale.json()["binding"]
    approve(client, route, binding)
    assert client.post(f"{incident_route}/close", headers=REQUESTER).status_code == 200
    invalidated = client.post(f"{route}/execute", headers=EXECUTOR, json={"binding": binding})
    assert invalidated.status_code == 409 and invalidated.json()["error"] == "approval_invalidated"

    incident_id = UUID(binding["preconditions"]["incident_id"])
    with owner.connect() as connection:
        assert connection.scalar(select(response_actions.c.id).where(
            response_actions.c.incident_id == incident_id,
        )) is None
        assert connection.scalar(select(simulated_session_containments.c.state).where(
            simulated_session_containments.c.incident_id == incident_id,
        )) is None


def test_execution_rechecks_reviewer_permission(executing_lab):
    client, owner = executing_lab
    receipt, route = request_approval(client, open_incident(owner))
    binding = receipt.json()["binding"]
    approve(client, route, binding)
    settings = Path(os.environ["TANO_ANALYSTS_FILE"])
    analysts = json.loads(settings.read_text(encoding="utf-8"))
    next(actor for actor in analysts["analysts"] if actor["id"] == "reviewer")["permissions"] = []
    settings.write_text(json.dumps(analysts), encoding="utf-8")
    restarted = FastAPI()
    bootstrap.configure_incidents(restarted)
    with TestClient(restarted) as restarted_client:
        denied = restarted_client.post(f"{route}/execute", headers=EXECUTOR, json={"binding": binding})
    assert denied.status_code == 403 and denied.json()["error"] == "approver_permission_invalid"


def test_simulator_failure_rolls_back_reservation_and_effect(executing_lab, monkeypatch):
    client, owner = executing_lab
    receipt, route = request_approval(client, open_incident(owner))
    binding = receipt.json()["binding"]
    approve(client, route, binding)
    original = playbook_store.contain_demo_session

    def fail_after_write(connection, incident_id, execution_id):
        original(connection, incident_id, execution_id)
        raise SQLAlchemyError("test rollback")

    with monkeypatch.context() as patch:
        patch.setattr(playbook_store, "contain_demo_session", fail_after_write)
        response = client.post(f"{route}/execute", headers=EXECUTOR, json={"binding": binding})
    assert response.status_code == 503 and response.json()["error"] == "execution_storage_unavailable"
    incident_id = UUID(binding["preconditions"]["incident_id"])
    with owner.connect() as connection:
        assert connection.scalar(select(response_actions.c.id).where(
            response_actions.c.incident_id == incident_id,
        )) is None
        assert connection.scalar(select(simulated_session_containments.c.state).where(
            simulated_session_containments.c.incident_id == incident_id,
        )) is None
    assert client.post(f"{route}/execute", headers=EXECUTOR, json={"binding": binding}).status_code == 200


@pytest.mark.parametrize("expected", ["failed", "unavailable"])
def test_failed_or_unavailable_readback_is_persisted_and_replayed(executing_lab, monkeypatch, expected):
    client, owner = executing_lab
    receipt, route = request_approval(client, open_incident(owner))
    binding = receipt.json()["binding"]
    approve(client, route, binding)
    incident_id = UUID(binding["preconditions"]["incident_id"])

    if expected == "failed":
        monkeypatch.setattr(playbook_store, "contain_demo_session", lambda *_: None)
    else:
        def unavailable(connection, *_):
            connection.execute(text("SELECT 1 / 0"))

        monkeypatch.setattr(playbook_store, "verify_demo_session", unavailable)

    response = client.post(f"{route}/execute", headers=EXECUTOR, json={"binding": binding})
    assert response.status_code == 200
    result = response.json()
    assert result["status"] == "succeeded" and result["verification_status"] == expected
    checked_at = datetime.fromisoformat(result["verification_checked_at"])
    assert checked_at >= datetime.fromisoformat(result["finished_at"])

    with owner.connect() as connection:
        action = connection.execute(select(response_actions).where(
            response_actions.c.incident_id == incident_id,
        )).mappings().one()
        assert action["verification_status"] == expected and action["verification_checked_at"] == checked_at
        assert verify_demo_session(connection, incident_id, action["id"]) == (expected == "unavailable")

    def unexpected_retry(*_):
        pytest.fail("A recorded verification must be replayed without another state change or read-back.")

    monkeypatch.setattr(playbook_store, "contain_demo_session", unexpected_retry)
    monkeypatch.setattr(playbook_store, "verify_demo_session", unexpected_retry)
    replay = client.post(f"{route}/execute", headers=EXECUTOR, json={"binding": binding})
    assert replay.status_code == 200 and replay.json() == result


def test_reconciliation_repairs_unavailable_readback_without_dispatch(executing_lab, lab, monkeypatch):
    client, owner = executing_lab
    disabled_client, _, _ = lab
    receipt, route = request_approval(client, open_incident(owner))
    binding = receipt.json()["binding"]
    body = {"binding": binding}
    endpoint = f"{route}/reconcile"
    approve(client, route, binding)

    assert client.post(endpoint, json=body).status_code == 401
    assert client.post(endpoint, headers=REVIEWER, json=body).status_code == 403
    missing = client.post(endpoint, headers=EXECUTOR, json=body)
    assert missing.status_code == 409 and missing.json()["error"] == "simulation_execution_not_recorded"

    def unavailable(connection, *_):
        connection.execute(text("SELECT 1 / 0"))

    with monkeypatch.context() as patch:
        patch.setattr(playbook_store, "verify_demo_session", unavailable)
        executed = client.post(f"{route}/execute", headers=EXECUTOR, json=body)
    assert executed.status_code == 200 and executed.json()["verification_status"] == "unavailable"
    action_id = UUID(executed.json()["id"])

    def unexpected_write(*_):
        pytest.fail("Reconciliation must never dispatch containment.")

    monkeypatch.setattr(playbook_store, "contain_demo_session", unexpected_write)
    mismatched = client.post(endpoint, headers=EXECUTOR, json={"binding": {**binding, "target": "other"}})
    assert mismatched.status_code == 409 and mismatched.json()["error"] == "approval_binding_mismatch"
    reconciled = disabled_client.post(endpoint, headers=EXECUTOR, json=body)
    assert reconciled.status_code == 200 and reconciled.json()["id"] == str(action_id)
    assert reconciled.json()["verification_status"] == "verified"
    replay = disabled_client.post(endpoint, headers=EXECUTOR, json=body)
    assert replay.json() == reconciled.json()

    with owner.connect() as connection:
        writes = connection.scalar(select(func.count()).select_from(audit_events).where(
            audit_events.c.resource_id == action_id, audit_events.c.action == "tool.simulator_write",
        ))
        assert writes == 1


def test_reconciliation_holds_unknown_receipt(executing_lab, monkeypatch):
    client, owner = executing_lab
    receipt, route = request_approval(client, open_incident(owner))
    binding = receipt.json()["binding"]
    approve(client, route, binding)
    incident_id = UUID(binding["preconditions"]["incident_id"])
    with owner.begin() as connection:
        connection.execute(response_actions.insert().values(
            id=uuid4(), approval_id=UUID(receipt.json()["id"]), incident_id=incident_id,
            executed_by="executor", correlation_id=uuid4(), status="running",
            verification_status="unavailable", created_at=func.clock_timestamp(),
        ))

    def unexpected_action(*_):
        pytest.fail("An unknown outcome must not call the simulator.")

    monkeypatch.setattr(playbook_store, "contain_demo_session", unexpected_action)
    monkeypatch.setattr(playbook_store, "verify_demo_session", unexpected_action)
    for operation in ("execute", "reconcile"):
        response = client.post(f"{route}/{operation}", headers=EXECUTOR, json={"binding": binding})
        assert response.status_code == 409 and response.json()["error"] == "simulation_outcome_unconfirmed"


def test_verification_storage_error_leaves_execution_committed(executing_lab, monkeypatch):
    client, owner = executing_lab
    receipt, route = request_approval(client, open_incident(owner))
    binding = receipt.json()["binding"]
    approve(client, route, binding)
    incident_id = UUID(binding["preconditions"]["incident_id"])

    def cannot_record(*_):
        raise SQLAlchemyError("test verification storage failure")

    with monkeypatch.context() as patch:
        patch.setattr(playbook_store, "_verify_once", cannot_record)
        response = client.post(f"{route}/execute", headers=EXECUTOR, json={"binding": binding})
    assert response.status_code == 503
    with owner.connect() as connection:
        action = connection.execute(select(response_actions).where(
            response_actions.c.incident_id == incident_id,
        )).mappings().one()
        assert action["status"] == "succeeded" and action["verification_status"] == "unavailable"
        assert action["verification_checked_at"] is None
        assert verify_demo_session(connection, incident_id, action["id"])

    def unexpected_containment(*_):
        pytest.fail("Verification recovery must preserve the original execution.")

    monkeypatch.setattr(playbook_store, "contain_demo_session", unexpected_containment)
    replay = client.post(f"{route}/execute", headers=EXECUTOR, json={"binding": binding})
    assert replay.status_code == 200
    assert replay.json()["id"] == str(action["id"]) and replay.json()["verification_status"] == "verified"


def test_audit_links_actor_action_and_outcome_without_payloads(executing_lab, lab, monkeypatch, tmp_path):
    _, owner = executing_lab
    _, _, analyst_engine = lab
    wazuh_token = "w" * 64
    wazuh_file = tmp_path / "wazuh-token"
    wazuh_file.write_text(wazuh_token, encoding="ascii")
    ingest_file = tmp_path / "ingest-database-url"
    monkeypatch.setenv("TANO_WAZUH_TOKEN_FILE", str(wazuh_file))
    monkeypatch.setenv("TANO_DATABASE_URL_FILE", str(ingest_file))
    ingest_engine = create_engine(owner.url, hide_parameters=True, connect_args={"options": "-c role=tano_ingest"})
    worker_engine = create_engine(owner.url, hide_parameters=True, connect_args={"options": "-c role=tano_worker"})
    monkeypatch.setattr(bootstrap, "database_engine", lambda path: ingest_engine if path == str(ingest_file)
                        else analyst_engine)
    monkeypatch.setattr(bootstrap, "enqueue_event", lambda _broker, event_id:
                        process_event(worker_engine, event_id, audit=append_event))
    monkeypatch.setattr(bootstrap, "enqueue_investigation", lambda *_: None)
    from tano import worker

    monkeypatch.setattr(worker, "engine", worker_engine)
    model_marker = "PRIVATE-MODEL-CONTENT"
    output = TriageOutput(
        summary=model_marker, evidence_reference="E1", missing_information="Unknown impact", follow_up="Review",
    )
    monkeypatch.setattr(worker, "infer", lambda *_: ModelResult(output, 80, 30, 100))
    app = FastAPI()
    bootstrap.configure_ingestion(app)
    bootstrap.configure_incidents(app)

    raw_marker = "PRIVATE-RAW-EVENT"
    note_marker = "PRIVATE-INCIDENT-NOTE"
    raw = json.loads((Path(__file__).parents[1] / "fixtures/wazuh/windows-application-100100.json").read_bytes())
    raw["id"] = f"audit-{uuid4()}"
    raw["agent"]["id"] = str(uuid4().int)[:16]
    raw["full_log"] = raw_marker
    url = "/api/v1/ingestion/wazuh/alerts"
    try:
        with TestClient(app) as client:
            rejected = client.post(url, json=raw, headers={"Authorization": "Bearer PRIVATE-INVALID-TOKEN"})
            sent = client.post(url, json=raw, headers={"Authorization": f"Bearer {wazuh_token}"})
            replay = client.post(url, json=raw, headers={"Authorization": f"Bearer {wazuh_token}"})
            assert (rejected.status_code, sent.status_code, replay.status_code) == (401, 201, 200)
            event_id = UUID(sent.json()["event_id"])
            with owner.connect() as connection:
                incident_id = connection.scalar(select(incident_events.c.incident_id).where(
                    incident_events.c.event_id == event_id,
                ))
            incident_route = f"/api/v1/incidents/{incident_id}"
            changed = client.patch(incident_route, headers=REQUESTER, json={"description": note_marker})
            assert changed.status_code == 200
            started = client.post(f"{incident_route}/investigations", headers=REQUESTER)
            assert started.status_code == 202
            worker.investigate.run(started.json()["id"])

            request, route = request_approval(client, incident_route)
            rejected_proposal = client.post(f"{route}/decision", headers=REVIEWER, json={
                "binding": request.json()["binding"], "decision": "rejected",
            })
            assert rejected_proposal.status_code == 200
            request, route = request_approval(client, incident_route)
            binding = request.json()["binding"]
            approved = client.post(f"{route}/decision", headers=REVIEWER, json={
                "binding": binding, "decision": "approved",
            })
            assert approved.status_code == 200
            denied = client.post(f"{route}/execute", headers=REVIEWER, json={"binding": binding})
            executed = client.post(f"{route}/execute", headers=EXECUTOR, json={"binding": binding})
            assert denied.status_code == 403 and executed.status_code == 200
            assert executed.json()["verification_status"] == "verified"
            assert client.get("/api/v1/audit-events", headers=REQUESTER).status_code == 403
            assert client.get("/api/v1/audit-events?limit=101", headers=AUDITOR).status_code == 422

            captured = []

            def events_for(response):
                trace = response.headers["X-Correlation-ID"]
                history = client.get("/api/v1/audit-events", headers=AUDITOR, params={"correlation_id": trace})
                assert history.status_code == 200
                events = history.json()["events"]
                assert events and all(event["correlation_id"] == trace for event in events)
                captured.extend(events)
                return {(event["actor_id"], event["action"], event["outcome"]) for event in events}

            assert events_for(rejected) == {("anonymous", "ingestion.receive", "denied")}
            assert events_for(sent) == {
                ("wazuh", "ingestion.receive", "accepted"), ("worker", "detection.process", "matched"),
                ("worker", "incident.open", "succeeded"), ("worker", "incident.link", "succeeded"),
            }
            assert events_for(replay) == {("wazuh", "ingestion.receive", "replayed")}
            assert events_for(changed) == {("requester", "incident:update", "succeeded")}
            assert events_for(started) == {
                ("requester", "investigation:start", "accepted"), ("worker", "investigation.run", "started"),
                ("worker", "tool.evidence_read", "succeeded"), ("worker", "tool.ollama", "started"),
                ("worker", "tool.ollama", "succeeded"), ("worker", "investigation.run", "succeeded"),
            }
            assert events_for(rejected_proposal) == {("reviewer", "approval.decide", "rejected")}
            assert events_for(request) == {("requester", "approval.request", "accepted")}
            assert events_for(approved) == {("reviewer", "approval.decide", "approved")}
            assert events_for(denied) == {("reviewer", "response.execute", "denied")}
            assert events_for(executed) == {
                ("executor", "response.execute", "succeeded"), ("lab-simulator", "tool.simulator_write", "succeeded"),
                ("lab-simulator", "tool.simulator_read", "verified"), ("lab-simulator", "response.verify", "verified"),
            }
            encoded = json.dumps(captured)
            for private in (wazuh_token, "a" * 64, "b" * 64, "d" * 64, "e" * 64,
                            raw_marker, model_marker, note_marker, "PRIVATE-INVALID-TOKEN"):
                assert private not in encoded
            assert all(datetime.fromisoformat(event["occurred_at"]).utcoffset() == timedelta(0) for event in captured)

        with owner.connect() as connection:
            for role in ("tano_ingest", "tano_worker", "tano_incident_api"):
                assert not connection.scalar(text(
                    "SELECT has_table_privilege(:role, 'audit_events', 'UPDATE, DELETE, TRUNCATE')"
                ), {"role": role})
            assert not connection.scalar(text("SELECT has_table_privilege('tano_worker', 'audit_events', 'SELECT')"))
            assert connection.scalar(select(audit_events.c.id).where(
                audit_events.c.correlation_id == UUID(executed.headers["X-Correlation-ID"]),
                audit_events.c.action == "response.verify",
            ))
    finally:
        ingest_engine.dispose()
        worker_engine.dispose()
