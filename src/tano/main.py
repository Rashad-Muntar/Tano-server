from typing import Literal

from fastapi import FastAPI

from tano.bootstrap import configure_incidents, configure_ingestion


app = FastAPI(title="Tano AI", openapi_url=None)
configure_ingestion(app)
configure_incidents(app)


@app.get("/api/v1/health")
def health() -> dict[str, Literal["ok"]]:
    return {"status": "ok"}
