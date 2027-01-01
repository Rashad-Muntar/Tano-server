from typing import Annotated, Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from tano.modules.agents.evidence import MAX_EVIDENCE, Evidence


class TimelineEvent(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    event_id: UUID
    evidence_id: UUID
    occurred_at: AwareDatetime
    collected_at: AwareDatetime | None
    event_type: str
    rule_id: str


class TimelineContradiction(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["event_after_evidence_collection"] = "event_after_evidence_collection"
    evidence_id: UUID
    occurred_at: AwareDatetime
    collected_at: AwareDatetime


class IncidentTimeline(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["completed"] = "completed"
    events: Annotated[list[TimelineEvent], Field(min_length=1, max_length=MAX_EVIDENCE)]
    contradictions: Annotated[list[TimelineContradiction], Field(max_length=MAX_EVIDENCE)]
    missing_information: list[str]
    limitations: list[str]
    follow_up: list[str]


def build_timeline(evidence: tuple[Evidence, ...]) -> IncidentTimeline:
    events = sorted(
        (TimelineEvent.model_validate({
            "event_id": item.event_id,
            "evidence_id": item.id,
            "occurred_at": item.facts["occurred_at"],
            "collected_at": item.facts.get("collected_at"),
            "event_type": item.facts.get("event_type", "unknown"),
            "rule_id": item.facts["rule_id"],
        }) for item in evidence),
        key=lambda event: (event.occurred_at, event.event_id),
    )
    contradictions = [
        TimelineContradiction(
            evidence_id=event.evidence_id,
            occurred_at=event.occurred_at,
            collected_at=event.collected_at,
        )
        for event in events
        if event.collected_at is not None and event.occurred_at > event.collected_at
    ]
    missing = ["Host activity beyond the selected alerts and its impact are unknown."]
    if any(event.collected_at is None for event in events):
        missing.append("Collection time is missing for one or more evidence records.")
    return IncidentTimeline(
        events=events,
        contradictions=contradictions,
        missing_information=missing,
        limitations=[
            f"The timeline uses up to {MAX_EVIDENCE} stored alerts from the investigation snapshot.",
            "The time check compares Windows event time with PostgreSQL evidence collection time.",
        ],
        follow_up=["Check the endpoint and database clocks if an event time follows evidence collection."]
        if contradictions else [],
    )
