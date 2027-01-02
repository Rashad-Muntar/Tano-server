# Tano AI

Run the local API from the repository root with Python 3.12 or newer and `uv`.

```powershell
uv run --locked uvicorn tano.main:app --app-dir src --host 127.0.0.1 --port 8001
```

[GET /api/v1/health](http://127.0.0.1:8001/api/v1/health) returns `{"status":"ok"}` when the API process is live.

Run the health endpoint tests with `uv run --locked pytest`.

For the authenticated Wazuh webhook, PostgreSQL setup and live replay check, see the [Wazuh ingestion runbook](docs/runbooks/wazuh-ingestion.md).

For optional Prometheus, Grafana, and lab Langfuse setup, see the [observability runbook](docs/runbooks/observability.md).
