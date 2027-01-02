"""Bounded throughput check for a fresh isolated Tano lab on loopback port 8081."""

import argparse
from copy import deepcopy
from datetime import UTC, datetime
import json
import math
from pathlib import Path
import time
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
from uuid import uuid4

BASE = "http://127.0.0.1:8081/api/v1"


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=int, default=180, choices=range(30, 301), metavar="30..300")
    parser.add_argument("--rate", type=int, default=4, choices=range(1, 6), metavar="1..5")
    parser.add_argument("--no-replays", action="store_true", help="Submit every alert identity exactly once.")
    args = parser.parse_args()

    root = Path(__file__).resolve().parents[1]
    token = (root / ".secrets/wazuh-token").read_text().strip()
    fixture = json.loads((root / "tests/fixtures/wazuh/windows-application-100100.json").read_text())
    now = datetime.now(UTC).isoformat()
    run_id = uuid4().hex
    http = build_opener(ProxyHandler({}), NoRedirect())
    latencies = []
    created = {}
    matched = ignored = replays = 0
    started = time.monotonic()
    for number in range(args.seconds * args.rate):
        time.sleep(max(0.0, started + number / args.rate - time.monotonic()))
        alert = deepcopy(fixture)
        source_index = number - 1 if not args.no_replays and number % 5 == 4 else number
        benign = source_index % 4 == 0
        alert["id"] = f"release-{run_id}-{source_index}"
        alert["timestamp"] = now
        alert["data"]["win"]["system"]["systemTime"] = now
        alert["rule"]["level"] = 4 if benign else 5
        request = Request(BASE + "/ingestion/wazuh/alerts", json.dumps(alert).encode(), {
            "Content-Type": "application/json", "Authorization": "Bearer " + token,
        })
        sent = time.monotonic()
        with http.open(request, timeout=5) as response:
            status = response.status
            body = json.load(response)
        latencies.append((time.monotonic() - sent) * 1000)
        if source_index == number:
            if status != 201 or body["created"] is not True:
                raise RuntimeError("Expected a newly stored event")
            created[source_index] = body["event_id"]
            ignored += int(benign)
            matched += int(not benign)
        else:
            if status != 200 or body != {"created": False, "event_id": created[source_index]}:
                raise RuntimeError("Replay returned a different event or write status")
            replays += 1

    ordered = sorted(latencies)
    print(json.dumps({
        "run_id": run_id, "requests": len(ordered), "created": len(created), "replays": replays,
        "expected_matched": matched, "expected_ignored": ignored,
        "duration_seconds": round(time.monotonic() - started, 2),
        "p50_ms": round(ordered[math.ceil(len(ordered) * 0.50) - 1], 2),
        "p95_ms": round(ordered[math.ceil(len(ordered) * 0.95) - 1], 2),
        "max_ms": round(ordered[-1], 2),
    }))


if __name__ == "__main__":
    main()
