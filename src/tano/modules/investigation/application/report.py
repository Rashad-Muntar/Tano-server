from tano.modules.agents.evidence import Evidence
from tano.modules.agents.triage.agent import TriageFailed


def assemble_report(evidence: tuple[Evidence, ...], report: dict) -> dict:
    timeline = report["timeline"]
    risk = report["risk_assessment"]
    scoped_events = {str(item.id): str(item.event_id) for item in evidence}

    for entries in (report["facts"], timeline["events"]):
        event_links = {entry["evidence_id"]: entry["event_id"] for entry in entries}
        if len(entries) != len(scoped_events) or event_links != scoped_events:
            raise TriageFailed("invalid_evidence_reference")

    summary = {**report["summary"], "support": "unverified"}
    inferences = [
        {**summary, "kind": "model_summary"},
        {**report["priority_rationale"], "kind": "triage_priority", "value": report["priority"]},
        {
            **risk["severity_rationale"],
            "kind": "proposed_severity",
            "status": "derived",
            "value": risk["proposed_severity"],
        },
    ]
    citations = [
        *(item["evidence_ids"] for item in inferences),
        *(item["evidence_ids"] for item in report["log_analysis"]["findings"]),
        *(item["evidence_ids"] for item in risk["affected_assets"]),
        *([item["evidence_id"]] for item in timeline["contradictions"]),
    ]
    if any(not ids or not set(ids) <= scoped_events.keys() for ids in citations):
        raise TriageFailed("invalid_evidence_reference")

    uncertainties = [
        {"text": text, "status": "insufficient_evidence", "evidence_ids": []}
        for text in report["unsupported_conclusions"]
    ]
    uncertainties.extend(
        {
            "text": "The cause of a conflict between event time and evidence collection time is unknown.",
            "status": "unresolved",
            "evidence_ids": [conflict["evidence_id"]],
        }
        for conflict in timeline["contradictions"]
    )

    missing = [*report["missing_information"], "Endpoint activity and impact beyond the selected alerts."]
    if any(not item.facts.get("collected_at") for item in evidence):
        missing.append("Collection time for one or more evidence records.")
    if any(not item.facts.get("agent_name") for item in evidence):
        missing.append("Wazuh agent name for one or more selected alerts.")

    return {
        **report,
        "summary": summary,
        "inferences": inferences,
        "uncertainties": uncertainties,
        "missing_information": list(dict.fromkeys(missing)),
    }
