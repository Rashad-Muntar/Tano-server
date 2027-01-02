from datetime import UTC, datetime
from uuid import uuid4

import pytest

from tano.modules.agents.evidence import MAX_EVIDENCE, Evidence
from tano.modules.agents.log_analysis.agent import analyze_logs


def alert(position, rule, timestamp):
    return Evidence(uuid4(), uuid4(), position, {"rule_id": rule, "occurred_at": timestamp})


def test_repeat_and_singleton_findings_cite_only_their_own_records():
    later = alert(1, "100100", "2026-12-31T16:01:03+00:00")
    earlier = alert(2, "100100", "2026-12-31T16:01:02+00:00")
    other_rule = alert(3, "100101", "2026-12-31T16:01:04+00:00")

    result = analyze_logs((later, earlier, other_rule))
    repeated, single = result.findings

    assert result.status == "completed"
    assert repeated.pattern == "repeated_alerts"
    assert repeated.alert_count == 2
    assert repeated.first_seen == datetime(2026, 12, 31, 16, 1, 2, tzinfo=UTC)
    assert repeated.last_seen == datetime(2026, 12, 31, 16, 1, 3, tzinfo=UTC)
    assert repeated.evidence_ids == [later.id, earlier.id]
    assert single.pattern == "single_alert"
    assert single.alert_count == 1 and single.evidence_ids == [other_rule.id]
    assert result.limitations and result.follow_up


@pytest.mark.parametrize("count", [0, MAX_EVIDENCE + 1])
def test_log_analysis_refuses_work_outside_the_evidence_bound(count):
    records = tuple(alert(i, "100100", "2026-12-31T16:01:02+00:00") for i in range(count))
    with pytest.raises(ValueError, match="bounded"):
        analyze_logs(records)
