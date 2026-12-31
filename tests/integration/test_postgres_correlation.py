import os
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Barrier
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, select

from tano.bootstrap import database_url
from tano.modules.incidents.infrastructure.postgres import incident_events, incidents
from tano.modules.ingestion.api.schemas import WazuhAlert
from tano.modules.ingestion.infrastructure.postgres import event_processing, store_event
from tano.processing import process_event


@pytest.mark.skipif(os.getenv("TANO_RUN_POSTGRES_TEST") != "1", reason="Dedicated lab PostgreSQL required")
def test_correlates_concurrent_events_and_replay_without_duplicating_links(monkeypatch, tmp_path):
    root = Path(__file__).parents[2]
    url = database_url(os.environ["TANO_DATABASE_URL_FILE"]).set(database="tano_test")
    test_settings = tmp_path / "database-url"
    test_settings.write_text(url.render_as_string(hide_password=False), encoding="utf-8")
    monkeypatch.setenv("TANO_DATABASE_URL_FILE", str(test_settings))
    command.upgrade(Config(str(root / "alembic.ini")), "head")

    source_fixture = (root / "tests/fixtures/wazuh/windows-application-100100.json").read_bytes()
    first = WazuhAlert.model_validate_json(source_fixture).normalized()
    first = replace(
        first,
        asset_id=str(uuid4().int)[:16],
        source_event_id=f"test-{uuid4()}",
        occurred_at=datetime(2026, 12, 31, 16, 0, tzinfo=UTC),
    )
    related = replace(
        first,
        source_event_id=f"test-{uuid4()}",
        occurred_at=first.occurred_at + timedelta(minutes=4),
        severity=7,
    )
    later = replace(first, source_event_id=f"test-{uuid4()}", occurred_at=first.occurred_at + timedelta(minutes=5))
    unrelated = replace(first, source_event_id=f"test-{uuid4()}", asset_id=str(uuid4().int)[:16])
    benign = replace(first, source_event_id=f"test-{uuid4()}", severity=4)
    engine = create_engine(url, isolation_level="READ COMMITTED", hide_parameters=True)

    try:
        receipts = [
            store_event(engine, event, source_fixture)
            for event in (first, related, later, unrelated, benign)
        ]
        ids = [receipt.event_id for receipt in receipts]
        barrier = Barrier(3, timeout=10)

        def deliver(event_id):
            barrier.wait()
            return process_event(engine, event_id)

        with ThreadPoolExecutor(max_workers=3) as workers:
            assert sorted(
                outcome or "duplicate" for outcome in workers.map(deliver, [ids[0], ids[1], ids[0]])
            ) == ["duplicate", "matched", "matched"]

        assert process_event(engine, ids[2]) == "matched"
        assert process_event(engine, ids[3]) == "matched"
        assert process_event(engine, ids[4]) == "ignored"
        assert not store_event(engine, first, source_fixture).created
        assert process_event(engine, ids[0]) is None

        with engine.connect() as connection:
            links = dict(connection.execute(
                select(incident_events.c.event_id, incident_events.c.incident_id)
                .where(incident_events.c.event_id.in_(ids))
            ).tuples().all())
            assert len(links) == 4
            assert links[ids[0]] == links[ids[1]]
            assert len(set(links.values())) == 3
            incident = connection.execute(
                select(incidents).where(incidents.c.id == links[ids[0]])
            ).mappings().one()
            assert incident["status"] == "open"
            assert incident["severity"] == 7
            assert incident["window_start"] == first.occurred_at
            assert connection.execute(
                select(event_processing.c.outcome).where(event_processing.c.event_id == ids[4])
            ).scalar_one() == "ignored"
    finally:
        engine.dispose()
