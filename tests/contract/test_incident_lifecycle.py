import json
from datetime import UTC, datetime
from uuid import UUID

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from tano.modules.incidents.api.credentials import load_analysts
from tano.modules.incidents.api.routes import incident_router
from tano.modules.incidents.application.lifecycle import IncidentNotFound
from tano.modules.incidents.domain.lifecycle import Incident, transition

LEAD_TOKEN = "a" * 64
TRIAGE_TOKEN = "b" * 64
WAZUH_TOKEN = "w" * 64
INCIDENT_ID = UUID("928ba316-dd26-4bf6-83be-0682a4ae8937")
ROUTE = f"/api/v1/incidents/{INCIDENT_ID}"


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def analyst_file(tmp_path):
    path = tmp_path / "analysts.json"
    path.write_text(json.dumps({"analysts": [
        {"id": "lead", "token": LEAD_TOKEN,
         "permissions": ["incident:assign", "incident:update", "incident:close"]},
        {"id": "triage", "token": TRIAGE_TOKEN, "permissions": ["incident:update"]},
    ]}), encoding="utf-8")
    return path


@pytest.fixture
def client_and_writes(analyst_file):
    time = datetime(2026, 12, 31, tzinfo=UTC)
    incident = Incident(INCIDENT_ID, "Lab alert", None, 5, "open", None, time, time, None)
    writes = []

    def save(incident_id, command, actor_id, correlation_id):
        nonlocal incident
        if incident_id != incident.id:
            raise IncidentNotFound
        incident = transition(incident, command, time)
        writes.append((actor_id, command.permission, correlation_id))
        return incident

    app = FastAPI()
    app.include_router(incident_router(load_analysts(str(analyst_file), WAZUH_TOKEN.encode()), save))
    with TestClient(app) as client:
        yield client, writes


def test_authorized_assignment_update_and_close(client_and_writes):
    client, writes = client_and_writes
    assignment = client.put(f"{ROUTE}/assignment", headers=bearer(LEAD_TOKEN), json={"assignee_id": "triage"})
    update = client.patch(
        ROUTE, headers=bearer(TRIAGE_TOKEN), json={"title": "Reviewed", "description": "Lab check", "severity": 7}
    )
    cleared = client.patch(ROUTE, headers=bearer(TRIAGE_TOKEN), json={"description": None})
    closure = client.post(f"{ROUTE}/close", headers=bearer(LEAD_TOKEN))

    assert [result.status_code for result in (assignment, update, cleared, closure)] == [200] * 4
    assert assignment.json()["assignee_id"] == "triage"
    assert update.json()["title"] == "Reviewed"
    assert update.json()["description"] == "Lab check"
    assert update.json()["severity"] == 7
    assert cleared.json()["description"] is None
    assert closure.json()["status"] == "closed"
    assert closure.json()["closed_at"]
    assert closure.json()["assignee_id"] == "triage"
    assert [actor for actor, _, _ in writes] == ["lead", "triage", "triage", "lead"]
    assert str(writes[-1][2]) == closure.headers["X-Correlation-ID"]


def test_closed_incident_rejects_all_analyst_changes(client_and_writes):
    client, writes = client_and_writes
    assert client.post(f"{ROUTE}/close", headers=bearer(LEAD_TOKEN)).status_code == 200
    rejected = (
        client.put(f"{ROUTE}/assignment", headers=bearer(LEAD_TOKEN), json={"assignee_id": "triage"}),
        client.patch(ROUTE, headers=bearer(LEAD_TOKEN), json={"severity": 8}),
        client.post(f"{ROUTE}/close", headers=bearer(LEAD_TOKEN)),
    )
    for response in rejected:
        assert response.status_code == 409
        assert response.json() == {
            "error": "incident_closed", "correlation_id": response.headers["X-Correlation-ID"],
        }
    assert len(writes) == 1


@pytest.mark.parametrize("headers", [{}, bearer(WAZUH_TOKEN), bearer("invalid")])
def test_missing_invalid_and_wazuh_credentials_cannot_mutate(client_and_writes, headers):
    client, writes = client_and_writes
    response = client.post(f"{ROUTE}/close", headers=headers)
    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"
    assert not writes


def test_ungranted_actions_and_unknown_assignee_cannot_mutate(client_and_writes):
    client, writes = client_and_writes
    assert client.post(f"{ROUTE}/close", headers=bearer(TRIAGE_TOKEN)).status_code == 403
    assert client.put(
        f"{ROUTE}/assignment", headers=bearer(TRIAGE_TOKEN), json={"assignee_id": "lead"},
    ).status_code == 403
    result = client.put(
        f"{ROUTE}/assignment", headers=bearer(LEAD_TOKEN), json={"assignee_id": "unknown"},
    )
    assert result.status_code == 422
    assert result.json()["error"] == "unknown_assignee"
    assert not writes


@pytest.mark.parametrize(
    "payload", [{}, {"title": " "}, {"title": None}, {"severity": None}, {"severity": "5"},
                {"severity": 17}, {"description": "\x00"}, {"status": "closed"}],
)
def test_invalid_updates_do_not_write(client_and_writes, payload):
    client, writes = client_and_writes
    assert client.patch(ROUTE, headers=bearer(LEAD_TOKEN), json=payload).status_code == 422
    assert not writes


def test_unknown_incident_returns_404(client_and_writes):
    client, writes = client_and_writes
    response = client.post("/api/v1/incidents/00000000-0000-0000-0000-000000000001/close", headers=bearer(LEAD_TOKEN))
    assert response.status_code == 404
    assert not writes


def test_registry_rejects_reused_wazuh_credential(analyst_file):
    with pytest.raises(RuntimeError, match="separate"):
        load_analysts(str(analyst_file), LEAD_TOKEN.encode())


def test_registry_rejects_duplicate_analyst_tokens(analyst_file):
    text = analyst_file.read_text(encoding="utf-8").replace(TRIAGE_TOKEN, LEAD_TOKEN)
    analyst_file.write_text(text, encoding="utf-8")
    with pytest.raises(RuntimeError, match="unique"):
        load_analysts(str(analyst_file), WAZUH_TOKEN.encode())
