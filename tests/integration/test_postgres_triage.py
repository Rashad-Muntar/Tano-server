import os
from dataclasses import replace
from datetime import datetime
from pathlib import Path
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, select, text

from tano.bootstrap import database_url
from tano.modules.agents.triage.agent import ModelResult, TriageOutput
from tano.modules.incidents.infrastructure.postgres import incident_events, incidents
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
        unrelated = replace(event, asset_id=str(uuid4().int)[:16], source_event_id=f"triage-other-{uuid4()}")
        unrelated_id = store_event(owner, unrelated, raw).event_id
        assert process_event(worker, unrelated_id) == "matched"
        with owner.connect() as connection:
            other_incident_id = connection.execute(
                select(incident_events.c.incident_id).where(incident_events.c.event_id == unrelated_id)
            ).scalar_one()
        with worker.connect() as connection:
            assert not connection.execute(text(
                "SELECT has_table_privilege(current_user, 'investigation_evidence', 'UPDATE')"
            )).scalar_one()
        other = start_investigation(analyst, other_incident_id, "lead", uuid4())
        other_evidence = claim_investigation(worker, other.id)
        assert other_evidence is not None and len(other_evidence) == 1
        assert other_evidence[0].event_id == unrelated_id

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
        finding = saved.report["log_analysis"]["findings"][0]
        assert finding["pattern"] == "repeated_alerts"
        assert finding["alert_count"] == 4
        assert finding["evidence_ids"] == [str(item.id) for item in evidence]
        assert str(other_evidence[0].id) not in finding["evidence_ids"]
        timeline = saved.report["timeline"]
        ordered = sorted(evidence, key=lambda item: (item.facts["occurred_at"], item.event_id))
        assert [(entry["event_id"], entry["evidence_id"]) for entry in timeline["events"]] == [
            (str(item.event_id), str(item.id)) for item in ordered
        ]
        assert all(
            datetime.fromisoformat(entry["collected_at"]) >= datetime.fromisoformat(entry["occurred_at"])
            for entry in timeline["events"]
        )
        assert timeline["contradictions"] == []
        assessment = saved.report["risk_assessment"]
        cited_ids = [str(item.id) for item in evidence]
        assert [fact["evidence_id"] for fact in saved.report["facts"]] == cited_ids
        assert saved.report["inferences"][0]["support"] == "unverified"
        assert all(set(item["evidence_ids"]) <= set(cited_ids) for item in saved.report["inferences"])
        assert saved.report["uncertainties"][0]["status"] == "insufficient_evidence"
        assert "Host impact" in saved.report["missing_information"]
        assert "Collection time for one or more evidence records." not in saved.report["missing_information"]
        assert assessment["proposed_severity"] == event.severity
        assert assessment["severity_rationale"]["evidence_ids"] == cited_ids
        assert assessment["affected_assets"] == [
            {"agent_name": event.fields["agent_name"], "evidence_ids": cited_ids}
        ]
        assert assessment["confidence"] == "unknown" and assessment["uncertainties"]
        with owner.connect() as connection:
            assert connection.execute(
                select(incidents.c.severity).where(incidents.c.id == incident_id)
            ).scalar_one() == event.severity
        assert saved.report["unsupported_conclusions"] and saved.output_tokens == 42
    finally:
        for engine in (owner, worker, analyst):
            engine.dispose()
