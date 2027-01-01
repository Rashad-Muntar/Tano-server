from pathlib import Path
from typing import Literal

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from tano.bootstrap import configure_incidents, configure_ingestion


app = FastAPI(title="Tano AI", openapi_url=None)
configure_ingestion(app)
configure_incidents(app)


@app.get("/api/v1/health")
def health() -> dict[str, Literal["ok"]]:
    return {"status": "ok"}


dashboard = Path(__file__).resolve().parents[2] / "frontend" / "dist"
if dashboard.is_dir():
    app.mount("/", StaticFiles(directory=dashboard, html=True), name="dashboard")
