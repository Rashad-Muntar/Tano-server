import json
import os
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from threading import Barrier
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, select

from tano.bootstrap import database_url
from tano.modules.ingestion.api.schemas import WazuhAlert
from tano.modules.ingestion.infrastructure.postgres import security_events, store_event


@pytest.mark.skipif(os.getenv("TANO_RUN_POSTGRES_TEST") != "1", reason="Dedicated lab PostgreSQL required")
def test_concurrent_delivery_stores_one_immutable_event(monkeypatch, tmp_path):
    root = Path(__file__).parents[2]
    url = database_url(os.environ["TANO_DATABASE_URL_FILE"]).set(database="tano_test")
    test_settings = tmp_path / "database-url"
    test_settings.write_text(url.render_as_string(hide_password=False), encoding="utf-8")
    monkeypatch.setenv("TANO_DATABASE_URL_FILE", str(test_settings))
    command.upgrade(Config(str(root / "alembic.ini")), "head")

    engine = create_engine(url, isolation_level="READ COMMITTED", hide_parameters=True)
    sample = json.loads((root / "tests/fixtures/wazuh/windows-application-100100.json").read_bytes())
    sample["id"] = f"test-{uuid4()}"
    raw = json.dumps(sample).encode()
    event = WazuhAlert.model_validate_json(raw).normalized()
    barrier = Barrier(6, timeout=10)

    def deliver():
        barrier.wait()
        return store_event(engine, event, raw)

    try:
        with ThreadPoolExecutor(max_workers=6) as workers:
            receipts = list(workers.map(lambda _: deliver(), range(6)))

        assert sum(receipt.created for receipt in receipts) == 1
        assert len({receipt.event_id for receipt in receipts}) == 1

        altered = store_event(engine, event, raw + b" ")
        assert not altered.created
        assert altered.event_id == receipts[0].event_id

        with engine.connect() as connection:
            row = connection.execute(select(security_events).where(
                security_events.c.source_event_id == sample["id"]
            )).mappings().one()
            assert row["id"] == receipts[0].event_id
            assert row["raw_payload"] == raw
            assert row["asset_id"] == "001"
            assert row["schema_version"] == 1
            assert row["occurred_at"] == datetime(2026, 12, 31, 16, 1, 2, 238782, tzinfo=UTC)
            assert row["ingested_at"].tzinfo is not None
    finally:
        engine.dispose()
