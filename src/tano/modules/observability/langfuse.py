import asyncio
import ipaddress
import json
import logging
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4

import httpx

logger = logging.getLogger(__name__)
LAB_NETWORKS = tuple(ipaddress.ip_network(block) for block in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


@dataclass(frozen=True, slots=True)
class Langfuse:
    endpoint: str
    public_key: str = field(repr=False)
    secret_key: str = field(repr=False)

    def record_generation(
        self, started_ns: int, model: str, usage: tuple[int, int] | None,
    ) -> None:
        attributes = [
            {"key": "langfuse.observation.type", "value": {"stringValue": "generation"}},
            {"key": "gen_ai.request.model", "value": {"stringValue": model}},
            {"key": "gen_ai.provider.name", "value": {"stringValue": "ollama"}},
        ]
        if usage is not None:
            attributes.extend([
                {"key": "gen_ai.usage.input_tokens", "value": {"intValue": str(usage[0])}},
                {"key": "gen_ai.usage.output_tokens", "value": {"intValue": str(usage[1])}},
            ])
        payload = {"resourceSpans": [{
            "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "tano-worker"}}]},
            "scopeSpans": [{"scope": {"name": "tano.observability"}, "spans": [{
                "traceId": uuid4().hex,
                "spanId": uuid4().hex[:16],
                "name": "triage.generate",
                "kind": 3,
                "startTimeUnixNano": str(started_ns),
                "endTimeUnixNano": str(max(time.time_ns(), started_ns)),
                "attributes": attributes,
                "status": {"code": 2 if usage is None else 1},
            }]}],
        }]}
        try:
            asyncio.run(self._export(payload))
        except (httpx.HTTPError, TimeoutError):
            logger.warning("Langfuse trace export failed")

    async def _export(self, payload: dict) -> None:
        async with asyncio.timeout(2):
            async with httpx.AsyncClient(
                trust_env=False, follow_redirects=False, auth=(self.public_key, self.secret_key),
            ) as client:
                async with client.stream(
                    "POST", self.endpoint, json=payload, headers={"x-langfuse-ingestion-version": "4"},
                ) as response:
                    response.raise_for_status()


def load_langfuse(path: str | None) -> Langfuse | None:
    if not path:
        return None
    try:
        settings = json.loads(Path(path).read_text(encoding="utf-8"))
        url = settings["base_url"]
        public = settings["public_key"]
        secret = settings["secret_key"]
        if not re.fullmatch(r"pk-lf-[A-Za-z0-9_-]{16,128}", public):
            raise ValueError
        if not re.fullmatch(r"sk-lf-[A-Za-z0-9_-]{16,128}", secret):
            raise ValueError
        parsed = urlsplit(url)
        if parsed.path not in ("", "/") or parsed.query or parsed.fragment or parsed.username is not None:
            raise ValueError
        if not re.fullmatch(r"[A-Za-z0-9.:-]+", parsed.netloc):
            raise ValueError
        if parsed.port is not None and not 1 <= parsed.port <= 65535:
            raise ValueError
        if parsed.hostname == "host.docker.internal":
            if parsed.scheme not in {"http", "https"}:
                raise ValueError
        else:
            address = ipaddress.IPv4Address(parsed.hostname)
            if parsed.scheme != "https" or not any(address in network for network in LAB_NETWORKS):
                raise ValueError
        endpoint = f"{parsed.scheme}://{parsed.netloc}/api/public/otel/v1/traces"
        return Langfuse(endpoint, public, secret)
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        raise RuntimeError("Invalid lab Langfuse settings") from None
