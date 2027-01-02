from datetime import UTC, datetime
from uuid import uuid4

from fastapi import FastAPI
from fastapi.testclient import TestClient

from tano.modules.incidents.application.lifecycle import Analyst
from tano.modules.investigation.api.routes import investigation_router
from tano.modules.investigation.application.workflow import Investigation, InvestigationIneligible


def test_api_requires_separate_capabilities_and_returns_the_saved_run():
    incident_id = uuid4()
    run = Investigation(uuid4(), incident_id, "queued", "llama3.2:3b", datetime.now(UTC), None, None, None,
                        None, None, None, None)
    scheduled = []
    identities = {
        "Bearer start": Analyst("lead", frozenset({"investigation:start"})),
        "Bearer read": Analyst("reader", frozenset({"investigation:read"})),
    }

    def start(identity, actor, _trace):
        assert actor == "lead"
        if identity != incident_id:
            raise InvestigationIneligible
        return run

    app = FastAPI()
    app.include_router(investigation_router(
        lambda headers: identities.get(headers[0]) if len(headers) == 1 else None,
        start, lambda _: run, scheduled.append, retry=start,
    ))
    route = f"/api/v1/incidents/{incident_id}/investigations"
    with TestClient(app) as client:
        assert client.post(route).status_code == 401
        assert client.post(route, headers={"Authorization": "Bearer read"}).status_code == 403
        assert client.get(route, headers={"Authorization": "Bearer start"}).status_code == 403
        other = client.post(f"/api/v1/incidents/{uuid4()}/investigations", headers={"Authorization": "Bearer start"})
        assert other.status_code == 409
        for _ in range(2):
            response = client.post(route, headers={"Authorization": "Bearer start"})
            assert response.status_code == 202
            assert response.json() == {"id": str(run.id), "incident_id": str(incident_id), "status": "queued"}
        assert client.get(route, headers={"Authorization": "Bearer read"}).json()["id"] == str(run.id)
        assert client.post(route + "/retry").status_code == 401
        assert client.post(route + "/retry", headers={"Authorization": "Bearer read"}).status_code == 403
        assert client.post(route + "/retry", headers={"Authorization": "Bearer start"}).status_code == 202

    assert scheduled == [run.id, run.id, run.id]
