from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from tano.modules.ingestion.api.routes import MAX_ALERT_BYTES, wazuh_router
from tano.modules.ingestion.application.ingest import (
    EventQueueUnavailable, EventStorageUnavailable, IngestionReceipt, ingest_and_schedule,
)

ROUTE = "/api/v1/ingestion/wazuh/alerts"
TOKEN = b"a" * 64
HEADERS = {"Authorization": f"Bearer {TOKEN.decode()}", "Content-Type": "application/json"}
ALERT = Path(__file__).parents[1] / "fixtures/wazuh/windows-application-100100.json"
EVENT_ID = UUID("3bce32e5-c30a-4ea7-961d-0bf68ac38eba")


@pytest.fixture
def client_and_writes():
    writes = []

    def save(event, raw, _trace):
        writes.append((event, raw))
        return IngestionReceipt(event_id=EVENT_ID, created=len(writes) == 1)

    app = FastAPI()
    app.include_router(wazuh_router(TOKEN, save))
    with TestClient(app) as client:
        yield client, writes


def test_valid_alert_is_normalized_and_replay_returns_original_identity(client_and_writes):
    client, writes = client_and_writes
    raw = ALERT.read_bytes()
    created = client.post(ROUTE, content=raw, headers=HEADERS)
    duplicate = client.post(ROUTE, content=raw, headers=HEADERS)

    assert created.status_code == 201
    assert created.json() == {"event_id": str(EVENT_ID), "created": True}
    assert duplicate.status_code == 200
    assert duplicate.json() == {"event_id": str(EVENT_ID), "created": False}
    event, stored_raw = writes[0]
    assert stored_raw == raw
    assert event.occurred_at == datetime(2026, 12, 31, 16, 1, 2, 238782, tzinfo=UTC)
    assert event.source_alert_at == datetime(2026, 12, 31, 16, 1, 2, 417000, tzinfo=UTC)
    assert event.asset_id == "001"
    assert event.schema_version == 1
    assert event.fields["provider"] == "TanoLab"


@pytest.mark.parametrize("value", [None, "Bearer wrong-token", "Basic credentials"])
def test_unauthorized_alert_is_rejected_before_validation(client_and_writes, value):
    client, writes = client_and_writes
    headers = {} if value is None else {"Authorization": value}
    response = client.post(ROUTE, content=b"not JSON", headers=headers)
    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == "Bearer"
    assert not writes


@pytest.mark.parametrize("body", [
    b"{",
    ALERT.read_bytes().replace(b'"100100"', b'"100101"'),
    ALERT.read_bytes().replace(b'"Application"', b'"Security"'),
    ALERT.read_bytes().replace(b'"TanoLab"', b'"Other"'),
    ALERT.read_bytes().replace(b'"100"', b'"101"'),
    ALERT.read_bytes().replace(b'"windows_eventchannel"', b'"json"'),
    ALERT.read_bytes().replace(b'"001"', b'1'),
    ALERT.read_bytes().replace(b'2026-12-31T16:01:02.417+0000', b'2026-02-30T16:01:02Z'),
])
def test_invalid_or_unsupported_alert_has_safe_correlated_error(client_and_writes, body):
    client, writes = client_and_writes
    response = client.post(ROUTE, content=body, headers=HEADERS)
    assert response.status_code == 422
    assert response.json() == {
        "error": "invalid_or_unsupported_alert",
        "correlation_id": response.headers["X-Correlation-ID"],
    }
    assert not writes


def test_oversized_stream_is_rejected(client_and_writes):
    client, writes = client_and_writes
    response = client.post(
        ROUTE, content=iter([b"a" * MAX_ALERT_BYTES, b"b"]), headers=HEADERS
    )
    assert response.status_code == 413
    assert not writes


def test_non_json_media_type_is_rejected(client_and_writes):
    client, writes = client_and_writes
    response = client.post(ROUTE, content=ALERT.read_bytes(), headers={
        **HEADERS, "Content-Type": "text/plain",
    })
    assert response.status_code == 415
    assert not writes


def test_storage_failure_is_correlated_and_does_not_expose_details():
    def fail(event, raw, _trace):
        raise EventStorageUnavailable("database-specific diagnostic")

    app = FastAPI()
    app.include_router(wazuh_router(TOKEN, fail))
    with TestClient(app) as client:
        response = client.post(ROUTE, content=ALERT.read_bytes(), headers=HEADERS)

    assert response.status_code == 503
    assert response.json()["error"] == "event_storage_unavailable"
    assert response.json()["correlation_id"] == response.headers["X-Correlation-ID"]
    assert "diagnostic" not in response.text


def test_replay_recovers_failed_queue_handoff():
    writes = []
    schedules = []

    def save(event, raw, _trace):
        writes.append(raw)
        return IngestionReceipt(event_id=EVENT_ID, created=len(writes) == 1)

    def schedule(event_id):
        schedules.append(event_id)
        assert len(writes) == len(schedules)
        if len(schedules) == 1:
            raise EventQueueUnavailable()

    def write(event, raw, trace):
        return ingest_and_schedule(event, raw, trace, write_event=save, schedule=schedule)

    app = FastAPI()
    app.include_router(wazuh_router(TOKEN, write))
    with TestClient(app) as client:
        first = client.post(ROUTE, content=ALERT.read_bytes(), headers=HEADERS)
        replay = client.post(ROUTE, content=ALERT.read_bytes(), headers=HEADERS)

    assert first.status_code == 503
    assert first.json()["error"] == "event_saved_queue_unavailable"
    assert replay.status_code == 200
    assert replay.json() == {"event_id": str(EVENT_ID), "created": False}
    assert schedules == [EVENT_ID, EVENT_ID]
