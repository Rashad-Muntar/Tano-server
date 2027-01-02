from uuid import uuid4

from fastapi import FastAPI
from fastapi.testclient import TestClient

from tano.modules.incidents.api.credentials import AnalystRegistry
from tano.modules.incidents.api.routes import incident_read_router
from tano.modules.incidents.application.lifecycle import Analyst
from tano.modules.playbooks.api.routes import approval_router

READER = {"Authorization": "Bearer " + "r" * 32}
REQUESTER = {"Authorization": "Bearer " + "q" * 32}
REVIEWER = {"Authorization": "Bearer " + "d" * 32}


def test_dashboard_reads_require_explicit_capabilities() -> None:
    registry = AnalystRegistry((
        (b"r" * 32, Analyst("reader", frozenset({"incident:read"}))),
        (b"q" * 32, Analyst("requester", frozenset({"approval:request"}))),
        (b"d" * 32, Analyst("reviewer", frozenset({"approval:decide"}))),
    ))
    app = FastAPI()
    app.include_router(incident_read_router(
        registry, lambda **filters: filters, lambda identity, offset: {"id": identity, "offset": offset},
    ))
    app.include_router(approval_router(
        registry.authenticate, None, None, None, None,
        list_requests=lambda requester, offset: {"requester": requester, "offset": offset},
    ))
    with TestClient(app) as client:
        paths = ("/api/v1/session", "/api/v1/incidents", "/api/v1/incidents/" + str(uuid4()), "/api/v1/approvals")
        assert all(client.get(path).status_code == 401 for path in paths)
        assert client.get(paths[0], headers=READER).json() == {"id": "reader", "permissions": ["incident:read"]}
        assert client.get(paths[1], headers=REQUESTER).status_code == 403
        assert client.get(paths[2], headers=REQUESTER).status_code == 403
        assert client.get(paths[1] + "?severity=17", headers=READER).status_code == 422
        response = client.get(paths[1] + "?source=wazuh&asset_id=001&severity=5&status=open&offset=50", headers=READER)
        assert response.status_code == 200
        assert response.json() == {
            "source": "wazuh", "asset_id": "001", "severity": 5, "status": "open",
            "offset": 50, "limit": 50, "since": None, "until": None,
        }
        assert response.headers["Cache-Control"] == "no-store"
        assert client.get(paths[2] + "?evidence_offset=50", headers=READER).json()["offset"] == 50
        assert client.get(paths[3], headers=READER).status_code == 403
        assert client.get(paths[3] + "?offset=50", headers=REQUESTER).json() == {"requester": "requester", "offset": 50}
        assert client.get(paths[3], headers=REVIEWER).json() == {"requester": None, "offset": 0}
