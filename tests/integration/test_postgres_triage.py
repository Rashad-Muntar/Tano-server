import os
from dataclasses import replace
from pathlib import Path
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, select

from tano.bootstrap import database_url
from tano.modules.agents.triage.agent import ModelResult, TriageOutput
from tano.modules.incidents.infrastructure.postgres import incident_events
from tano.modules.ingestion.api.schemas import WazuhAlert
from tano.modules.ingestion.infrastructure.postgres import store_event
from tano.modules.investigation.application.workflow import run_triage
from tano.modules.investigation.infrastructure.postgres import (
    claim_investigation, finish_investigation, read_investigation, start_investigation,
)
from tano.processing import process_event


@pytest.mark.skipif(os.getenv("TANO_RUN_POSTGRES_TEST") != "1", reason="Dedicated lab PostgreSQL required")
def test_scoped_roles_persist_one_run_and_report_with_four_stored_evidence_rows(monkeypatch, tmp_path):
    root = Path(__file__).parents[2]
    url = database_url(os.environ["TANO_DATABASE_URL_FILE"]).set(database="tano_test")
    settings = tmp_path / "database-url"
    settings.write_text(url.render_as_string(hide_password=False), encoding="utf-8")
    monkeypatch.setenv("TANO_DATABASE_URL_FILE", str(settings))
    command.upgrade(Config(str(root / "alembic.ini")), "head")

    owner = create_engine(url, hide_parameters=True)
    worker = create_engine(url, hide_parameters=True, connect_args={"options": "-c role=tano_worker"})
    analyst = create_engine(url, hide_parameters=True, connect_args={"options": "-c role=tano_incident_api"})
    try:
        raw = (root / "tests/fixtures/wazuh/windows-application-100100.json").read_bytes()
        event = replace(WazuhAlert.model_validate_json(raw).normalized(), asset_id=str(uuid4().int)[:16])
        event_ids = set()
        for _ in range(5):
            event_id = store_event(owner, replace(event, source_event_id=f"triage-{uuid4()}"), raw).event_id
            event_ids.add(event_id)
            assert process_event(worker, event_id) == "matched"
        with owner.connect() as connection:
            incident_id = connection.execute(
                select(incident_events.c.incident_id).where(incident_events.c.event_id == event_id)
            ).scalar_one()
        run = start_investigation(analyst, incident_id, "lead", uuid4())
        assert start_investigation(analyst, incident_id, "lead", uuid4()).id == run.id
        evidence = claim_investigation(worker, run.id)
        assert evidence is not None
        assert len(evidence) == 4 and all(item.event_id in event_ids for item in evidence)
        assert claim_investigation(worker, run.id) is None
        assert read_investigation(analyst, incident_id).status == "running"

        output = TriageOutput.model_validate({
            "summary": "Observed Windows lab alert",
            "evidence_reference": "E1",
            "missing_information": "Host impact",
            "follow_up": "Review authorized host evidence",
        })
        report = run_triage(evidence, lambda *_: ModelResult(output, 80, 42, 50))
        finish_investigation(worker, run.id, result=report)
        finish_investigation(worker, run.id, error="late_failure")
        saved = read_investigation(analyst, incident_id)
        assert saved.status == "completed" and saved.model == "llama3.2:3b"
        assert saved.report == report.report
        assert saved.report["summary"]["evidence_ids"] == [str(evidence[0].id)]
        assert saved.report["unsupported_conclusions"] and saved.output_tokens == 42
    finally:
        for engine in (owner, worker, analyst):
            engine.dispose()
