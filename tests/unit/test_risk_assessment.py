from uuid import uuid4

from tano.modules.agents.evidence import Evidence
from tano.modules.agents.risk_assessment.agent import assess_risk


def alert(severity: int, agent_name: str = "") -> Evidence:
    return Evidence(uuid4(), uuid4(), 1, {"severity": severity, "agent_name": agent_name})


def test_peak_severity_and_agent_names_cite_their_own_alerts():
    peak = alert(8, "lab-windows")
    lower = alert(5, "lab-windows")
    other_peak = alert(8, "lab-backup")

    result = assess_risk((peak, lower, other_peak))

    assert result.proposed_severity == 8
    assert result.severity_rationale.evidence_ids == [peak.id, other_peak.id]
    assert {asset.agent_name: asset.evidence_ids for asset in result.affected_assets} == {
        "lab-windows": [peak.id, lower.id],
        "lab-backup": [other_peak.id],
    }
    assert result.confidence == "unknown"
    assert result.confidence_rationale and result.uncertainties


def test_older_snapshot_with_no_agent_name_reports_the_gap():
    unnamed = Evidence(uuid4(), uuid4(), 1, {"severity": 5})

    result = assess_risk((unnamed,))

    assert result.affected_assets == []
    assert result.severity_rationale.evidence_ids == [unnamed.id]
    assert any("lack a stored Wazuh agent name" in gap for gap in result.uncertainties)
