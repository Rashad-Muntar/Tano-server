import os
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from threading import Barrier
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, select, text

from tano.bootstrap import database_url
from tano.modules.incidents.domain.lifecycle import AssignIncident, CloseIncident, IncidentClosed, UpdateIncident
from tano.modules.incidents.infrastructure.postgres import incident_events, incident_mutations, incidents, mutate_incident
from tano.modules.ingestion.api.schemas import WazuhAlert
from tano.modules.ingestion.infrastructure.postgres import store_event
from tano.processing import process_event


@pytest.fixture
def migrated_database(monkeypatch, tmp_path):
    if os.getenv("TANO_RUN_POSTGRES_TEST") != "1":
        pytest.skip("Dedicated lab PostgreSQL required")

    root = Path(__file__).parents[2]
    url = database_url(os.environ["TANO_DATABASE_URL_FILE"]).set(database="tano_test")
    settings = tmp_path / "database-url"
    settings.write_text(url.render_as_string(hide_password=False), encoding="utf-8")
    monkeypatch.setenv("TANO_DATABASE_URL_FILE", str(settings))
    command.upgrade(Config(str(root / "alembic.ini")), "head")
    def engine_for(role: str | None = None):
        settings = {"options": f"-c role={role}"} if role else {}
        return create_engine(url, isolation_level="READ COMMITTED", hide_parameters=True, connect_args=settings)

    engine = engine_for()
    worker_engine = engine_for("tano_worker")
    analyst_engine = engine_for("tano_incident_api")
    try:
        yield engine, worker_engine, analyst_engine
    finally:
        engine.dispose()
        worker_engine.dispose()
        analyst_engine.dispose()


def test_mutations_preserve_alert_links_and_only_one_concurrent_close_wins(migrated_database):
    engine, worker_engine, analyst_engine = migrated_database
    with worker_engine.connect() as connection:
        assert connection.execute(text("SELECT current_user")).scalar_one() == "tano_worker"
    with analyst_engine.connect() as connection:
        assert connection.execute(text("SELECT current_user")).scalar_one() == "tano_incident_api"
    source = Path(__file__).parents[1] / "fixtures/wazuh/windows-application-100100.json"
    raw = source.read_bytes()
    event = replace(
        WazuhAlert.model_validate_json(raw).normalized(),
        source_event_id=f"test-{uuid4()}",
        asset_id=str(uuid4().int)[:16],
    )
    first = store_event(engine, event, raw)
    assert process_event(worker_engine, first.event_id) == "matched"

    with engine.connect() as connection:
        incident_id = connection.execute(
            select(incident_events.c.incident_id).where(incident_events.c.event_id == first.event_id)
        ).scalar_one()

    assign_trace = uuid4()
    update_trace = uuid4()
    assigned = mutate_incident(analyst_engine, incident_id, AssignIncident("triage"), "lead", assign_trace)
    assert assigned.assignee_id == "triage"
    updated = mutate_incident(analyst_engine, incident_id, UpdateIncident({"severity": 6}), "triage", update_trace)
    assert updated.severity == 6

    barrier = Barrier(2, timeout=10)

    def try_close(_):
        trace = uuid4()
        barrier.wait()
        try:
            return mutate_incident(analyst_engine, incident_id, CloseIncident(), "lead", trace), trace
        except IncidentClosed:
            return None, trace

    with ThreadPoolExecutor(max_workers=2) as pool:
        attempts = list(pool.map(try_close, range(2)))
    closed, close_trace = next((incident, trace) for incident, trace in attempts if incident is not None)
    assert sum(incident is not None for incident, _ in attempts) == 1
    assert closed.status == "closed"
    assert closed.closed_at

    with pytest.raises(IncidentClosed):
        mutate_incident(analyst_engine, incident_id, UpdateIncident({"severity": 9}), "lead", uuid4())

    followup = store_event(engine, replace(event, source_event_id=f"test-{uuid4()}", severity=9), raw)
    assert process_event(worker_engine, followup.event_id) == "matched"

    with engine.connect() as connection:
        links = set(connection.execute(
            select(incident_events.c.event_id).where(incident_events.c.incident_id == incident_id)
        ).scalars())
        audit = {
            row.correlation_id: (row.actor_id, row.operation)
            for row in connection.execute(select(incident_mutations).where(incident_mutations.c.incident_id == incident_id))
        }
        persisted = connection.execute(
            select(incident_events.c.incident_id).where(incident_events.c.event_id == followup.event_id)
        ).scalar_one()
        incident_now = connection.execute(select(incidents).where(incidents.c.id == incident_id)).mappings().one()

    assert links == {first.event_id, followup.event_id}
    assert persisted == incident_id
    assert incident_now["status"] == "closed"
    assert incident_now["severity"] == 6
    assert incident_now["updated_at"] == closed.updated_at
    assert audit == {
        assign_trace: ("lead", "incident:assign"),
        update_trace: ("triage", "incident:update"),
        close_trace: ("lead", "incident:close"),
    }
