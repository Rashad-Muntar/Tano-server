import json
import time

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from tano.modules.observability.langfuse import load_langfuse
from tano.modules.observability.metrics import metrics_router


def test_metrics_are_opt_in_and_require_the_dedicated_service_token(tmp_path):
    token = "a" * 40
    token_file = tmp_path / "metrics-token"
    token_file.write_text(token)
    app = FastAPI()
    client = TestClient(app)
    assert client.get("/metrics").status_code == 404
    with pytest.raises(RuntimeError, match="distinct metrics token"):
        metrics_router(str(token_file), dict, lambda: None, lambda _: True)

    def collect():
        return {
            "postgres": "reachable",
            "ingestion_lag_ms": 1500,
            "last_model_ms": None,
            "unexpected": "sensitive data",
        }

    app.include_router(metrics_router(str(token_file), collect, lambda: None, lambda _: False))
    assert client.get("/metrics").status_code == 401
    assert client.get("/metrics", headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert client.get("/metrics", headers=[("Authorization", f"Bearer {token}")] * 2).status_code == 401
    result = client.get("/metrics", headers={"Authorization": f"Bearer {token}"})
    assert result.status_code == 200
    assert result.headers["Content-Type"].startswith("text/plain; version=0.0.4")
    assert result.headers["Cache-Control"] == "no-store"
    assert "tano_postgres_reachable 1\n" in result.text
    assert "tano_redis_reachable 0\n" in result.text
    assert "tano_ingestion_lag_seconds 1.5\n" in result.text
    assert "queue_depth" not in result.text
    assert "last_model" not in result.text
    assert "sensitive data" not in result.text


def test_langfuse_exports_only_generation_metadata_and_handles_endpoint_failure(tmp_path, monkeypatch, caplog):
    settings = tmp_path / "langfuse.json"
    settings.write_text(json.dumps({
        "base_url": "http://host.docker.internal:3001",
        "public_key": "pk-lf-" + "p" * 32,
        "secret_key": "sk-lf-" + "s" * 32,
    }))
    assert load_langfuse(None) is None
    exporter = load_langfuse(str(settings))
    requests = []

    def receive(request):
        requests.append(request)
        return httpx.Response(200 if len(requests) == 1 else 503)

    client_type = httpx.AsyncClient
    monkeypatch.setattr(
        httpx, "AsyncClient", lambda **options: client_type(transport=httpx.MockTransport(receive), **options),
    )
    exporter.record_generation(time.time_ns(), "llama3.2:3b", (70, 20))
    exporter.record_generation(time.time_ns(), "llama3.2:3b", None)
    assert len(requests) == 2
    first, second = requests
    assert first.method == "POST"
    assert first.url.path == "/api/public/otel/v1/traces"
    assert first.headers["authorization"].startswith("Basic ")
    assert first.headers["x-langfuse-ingestion-version"] == "4"
    span = json.loads(first.content)["resourceSpans"][0]["scopeSpans"][0]["spans"][0]
    assert set(span) == {"traceId", "spanId", "name", "kind", "startTimeUnixNano", "endTimeUnixNano", "attributes", "status"}
    assert {attribute["key"]: attribute["value"] for attribute in span["attributes"]} == {
        "langfuse.observation.type": {"stringValue": "generation"},
        "gen_ai.request.model": {"stringValue": "llama3.2:3b"},
        "gen_ai.provider.name": {"stringValue": "ollama"},
        "gen_ai.usage.input_tokens": {"intValue": "70"},
        "gen_ai.usage.output_tokens": {"intValue": "20"},
    }
    assert b'"code":2' in second.content
    assert "Langfuse trace export failed" in caplog.text
    assert "host.docker.internal" not in caplog.text


@pytest.mark.parametrize("url", [
    "https://cloud.langfuse.com",
    "http://192.168.1.15",
    "http://user@host.docker.internal",
    "http://host.docker.internal?query=1",
])
def test_langfuse_rejects_unapproved_destinations_and_does_not_log_secrets(tmp_path, url):
    settings = tmp_path / "langfuse.json"
    settings.write_text(json.dumps({
        "base_url": url,
        "public_key": "pk-lf-" + "p" * 32,
        "secret_key": "sk-lf-" + "s" * 32,
    }))
    with pytest.raises(RuntimeError, match="^Invalid lab Langfuse settings$"):
        load_langfuse(str(settings))
