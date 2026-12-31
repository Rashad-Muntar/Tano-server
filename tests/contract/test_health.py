from fastapi.testclient import TestClient

from tano.main import app


def test_health_reports_liveness() -> None:
    with TestClient(app) as client:
        response = client.get("/api/v1/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_health_rejects_post() -> None:
    with TestClient(app) as client:
        response = client.post("/api/v1/health")

    assert response.status_code == 405
