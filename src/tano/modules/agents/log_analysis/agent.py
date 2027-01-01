from collections import defaultdict
from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from tano.modules.agents.evidence import MAX_EVIDENCE, Evidence


class LogFinding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    pattern: Literal["single_alert", "repeated_alerts"]
    rule_id: str
    alert_count: Annotated[int, Field(ge=1, le=MAX_EVIDENCE)]
    first_seen: datetime
    last_seen: datetime
    evidence_ids: Annotated[list[UUID], Field(min_length=1, max_length=MAX_EVIDENCE)]


class LogAnalysis(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["completed"] = "completed"
    findings: Annotated[list[LogFinding], Field(min_length=1, max_length=MAX_EVIDENCE)]
    limitations: list[str]
    follow_up: list[str]


def analyze_logs(evidence: tuple[Evidence, ...]) -> LogAnalysis:
    if not 1 <= len(evidence) <= MAX_EVIDENCE:
        raise ValueError("Log analysis requires a bounded investigation evidence snapshot")

    by_rule: dict[str, list[Evidence]] = defaultdict(list)
    for alert in evidence:
        by_rule[str(alert.facts["rule_id"])].append(alert)

    findings = []
    for rule_id, alerts in sorted(by_rule.items()):
        timestamps = [datetime.fromisoformat(str(alert.facts["occurred_at"])) for alert in alerts]
        findings.append(LogFinding(
            pattern="repeated_alerts" if len(alerts) > 1 else "single_alert",
            rule_id=rule_id,
            alert_count=len(alerts),
            first_seen=min(timestamps),
            last_seen=max(timestamps),
            evidence_ids=[alert.id for alert in alerts],
        ))

    return LogAnalysis(
        findings=findings,
        limitations=[
            f"The analysis covers at most {MAX_EVIDENCE} stored normalized alerts linked to this investigation.",
            "Other Windows logs and activity outside the selected records are unavailable in this analysis.",
        ],
        follow_up=["Review additional authorized Windows logs if the selected alerts leave a gap."],
    )
