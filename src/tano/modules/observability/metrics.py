import re
from collections.abc import Callable, Mapping
from hmac import compare_digest
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request, Response


def metrics_router(
    token_file: str,
    collect: Callable[[], Mapping[str, object]],
    queue_depth: Callable[[], int | None],
    credential_in_use: Callable[[bytes], bool],
) -> APIRouter:
    try:
        token = Path(token_file).read_bytes().strip()
    except OSError:
        raise RuntimeError("Could not read the metrics service token") from None
    if not re.fullmatch(rb"[A-Za-z0-9_-]{32,128}", token) or credential_in_use(token):
        raise RuntimeError("Use a distinct metrics token with 32–128 URL-safe characters")

    router = APIRouter()

    @router.get("/metrics", include_in_schema=False)
    def scrape(request: Request) -> Response:
        headers = request.headers.getlist("authorization")
        scheme, _, credential = headers[0].partition(" ") if len(headers) == 1 else ("", "", "")
        if scheme.lower() != "bearer" or not compare_digest(credential.encode(), token):
            raise HTTPException(401, "unauthorized", headers={"WWW-Authenticate": "Bearer"})

        status = collect()
        depth = queue_depth()
        gauges = {
            "tano_postgres_reachable": int(status.get("postgres") == "reachable"),
            "tano_redis_reachable": int(depth is not None),
            "tano_detection_queue_depth": depth,
            "tano_ingestion_lag_seconds": seconds(status.get("ingestion_lag_ms")),
            "tano_investigations_failed_24h": status.get("failed_investigations_24h"),
            "tano_last_model_duration_seconds": seconds(status.get("last_model_ms")),
        }
        body = "".join(
            f"# TYPE {name} gauge\n{name} {value}\n"
            for name, value in gauges.items()
            if type(value) in (int, float)
        )
        return Response(body, headers={
            "Content-Type": "text/plain; version=0.0.4; charset=utf-8",
            "Cache-Control": "no-store",
        })

    return router


def seconds(milliseconds: object) -> float | None:
    return milliseconds / 1000 if type(milliseconds) in (int, float) else None
