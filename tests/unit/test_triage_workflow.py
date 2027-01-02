import json
from uuid import uuid4

import pytest

from tano.modules.agents.triage.agent import Evidence, ModelResult, TriageFailed, TriageOutput
from tano.modules.agents.triage import ollama
from tano.modules.agents.triage.ollama import local_endpoint
from tano.modules.investigation.application.report import assemble_report
from tano.modules.investigation.application.workflow import run_triage


def example_output(reference):
    return TriageOutput.model_validate({
        "summary": "A lab alert was observed.",
        "evidence_reference": reference,
        "missing_information": "Host impact",
        "follow_up": "Review authorized endpoint evidence.",
    })


def test_workflow_uses_one_model_call_and_only_scoped_citations():
    evidence = Evidence(uuid4(), uuid4(), 1, {"severity": 5, "source": "wazuh", "rule_id": "100100", "occurred_at": "2026-12-31T16:01:02+00:00"})
    calls = []

    def infer(selected, priority):
        calls.append((selected, priority))
        return ModelResult(example_output("E1"), 250, 55, 100)

    report = run_triage((evidence,), infer).report
    assert calls == [((evidence,), "medium")]
    assert report["summary"]["evidence_ids"] == [str(evidence.id)]
    assert report["facts"][0]["event_id"] == str(evidence.event_id)
    assert report["priority_rationale"]["evidence_ids"] == [str(evidence.id)]
    assert report["unsupported_conclusions"]
    finding = report["log_analysis"]["findings"][0]
    assert finding["pattern"] == "single_alert" and finding["evidence_ids"] == [str(evidence.id)]
    timeline = report["timeline"]
    assert timeline["events"][0]["evidence_id"] == str(evidence.id)
    assert timeline["events"][0]["event_id"] == str(evidence.event_id)
    assert timeline["contradictions"] == [] and timeline["missing_information"]
    risk = report["risk_assessment"]
    assert risk["proposed_severity"] == 5 and risk["confidence"] == "unknown"
    assert risk["severity_rationale"]["evidence_ids"] == [str(evidence.id)]
    assert [item["kind"] for item in report["inferences"]] == [
        "model_summary", "triage_priority", "proposed_severity",
    ]
    assert all(item["evidence_ids"] == [str(evidence.id)] for item in report["inferences"])
    assert report["uncertainties"][0]["status"] == "insufficient_evidence"
    assert report["uncertainties"][0]["evidence_ids"] == []
    assert "Collection time for one or more evidence records." in report["missing_information"]
    assert "Wazuh agent name for one or more selected alerts." in report["missing_information"]


def test_model_claim_remains_unverified_and_timeline_conflict_is_cited():
    evidence = Evidence(uuid4(), uuid4(), 1, {
        "severity": 5, "rule_id": "100100",
        "occurred_at": "2026-12-31T16:02:00Z", "collected_at": "2026-12-31T16:01:00Z",
    })
    output = example_output("E1").model_copy(update={"summary": "Host compromise was confirmed."})

    report = run_triage((evidence,), lambda *_: ModelResult(output, 80, 42, 50)).report

    assert report["summary"]["support"] == "unverified"
    assert report["inferences"][0]["text"] == output.summary
    assert report["inferences"][0]["support"] == "unverified"
    assert "summary" not in report["facts"][0]
    assert report["uncertainties"][1]["status"] == "unresolved"
    assert report["uncertainties"][1]["evidence_ids"] == [str(evidence.id)]


@pytest.mark.parametrize("section", ["log_analysis", "risk_assessment", "timeline"])
def test_report_assembly_rejects_evidence_or_events_outside_scope(section):
    evidence = Evidence(uuid4(), uuid4(), 1, {
        "severity": 5, "rule_id": "100100", "occurred_at": "2026-12-31T16:01:00Z",
    })
    report = run_triage((evidence,), lambda *_: ModelResult(example_output("E1"), 80, 42, 50)).report
    outsider = str(uuid4())
    if section == "log_analysis":
        report[section]["findings"][0]["evidence_ids"] = [outsider]
    elif section == "risk_assessment":
        report[section]["severity_rationale"]["evidence_ids"] = [outsider]
    else:
        report[section]["events"][0]["event_id"] = outsider

    with pytest.raises(TriageFailed, match="invalid_evidence_reference"):
        assemble_report((evidence,), report)


def test_out_of_scope_model_reference_is_rejected():
    evidence = Evidence(uuid4(), uuid4(), 1, {"severity": 5})
    with pytest.raises(TriageFailed, match="invalid_evidence_reference"):
        run_triage((evidence,), lambda *_: ModelResult(example_output("E2"), 1, 1, 1))


@pytest.mark.parametrize("base", ["https://example.com", "http://localhost:11434/other",
                                  "http://attacker@localhost:11434", "http://localhost:11434?route=other"])
def test_ollama_endpoint_does_not_accept_remote_or_rewritten_urls(base):
    with pytest.raises(ValueError):
        local_endpoint(base)


def test_summary_must_cite_evidence():
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        example_output(None)


def test_ollama_prompt_excludes_agent_name(monkeypatch):
    evidence = Evidence(uuid4(), uuid4(), 1, {"severity": 5, "agent_name": "lab-private-name"})

    async def request(_url, payload):
        prompt = json.loads(payload["messages"][1]["content"])
        assert prompt["evidence"] == [{"reference": "E1", "severity": 5}]
        return json.dumps({
            "message": {"content": example_output("E1").model_dump_json()},
            "done": True,
            "prompt_eval_count": 80,
            "eval_count": 42,
        }).encode()

    monkeypatch.setattr(ollama, "request_triage", request)
    assert ollama.infer("http://localhost:11434", (evidence,), "medium").output == example_output("E1")
