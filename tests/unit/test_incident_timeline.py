from uuid import UUID, uuid4

from tano.modules.agents.evidence import Evidence
from tano.modules.agents.investigation.timeline import build_timeline


def alert(event_number: int, occurred_at: str, collected_at: str | None = None) -> Evidence:
    facts = {"occurred_at": occurred_at, "rule_id": "100100", "event_type": "windows.application"}
    if collected_at is not None:
        facts["collected_at"] = collected_at
    return Evidence(uuid4(), UUID(int=event_number), 1, facts)


def test_timeline_orders_by_instant_and_uses_event_id_to_break_ties():
    first = alert(3, "2026-12-31T10:00:00-06:00")
    second = alert(1, "2026-12-31T16:01:00Z")
    third = alert(2, "2026-12-31T16:01:00Z")

    result = build_timeline((third, first, second))

    assert [(entry.event_id, entry.evidence_id) for entry in result.events] == [
        (item.event_id, item.id) for item in (first, second, third)
    ]
    assert result.contradictions == []
    assert any("Collection time is missing" in gap for gap in result.missing_information)
    assert result.follow_up == []


def test_timeline_cites_only_the_alert_with_a_timestamp_conflict():
    collected = "2026-12-31T16:01:00Z"
    later = alert(1, "2026-12-31T16:02:00Z", collected)
    simultaneous = alert(2, collected, collected)

    result = build_timeline((later, simultaneous))

    assert [event.evidence_id for event in result.events] == [simultaneous.id, later.id]
    assert len(result.contradictions) == 1
    conflict = result.contradictions[0]
    assert conflict.kind == "event_after_evidence_collection"
    assert conflict.evidence_id == later.id
    assert conflict.occurred_at > conflict.collected_at
    assert result.follow_up
    assert all("Collection time is missing" not in gap for gap in result.missing_information)
