from dataclasses import dataclass
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

MAX_EVIDENCE = 4
Reference = Literal["E1", "E2", "E3", "E4"]
ShortText = Annotated[str, Field(min_length=1, max_length=72)]


@dataclass(frozen=True, slots=True)
class Evidence:
    id: UUID
    event_id: UUID
    position: int
    facts: dict[str, str | int]

    @property
    def reference(self) -> str:
        return f"E{self.position}"


class TriageOutput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    summary: Annotated[str, Field(min_length=1, max_length=108)]
    evidence_reference: Reference
    missing_information: ShortText
    follow_up: ShortText


@dataclass(frozen=True, slots=True)
class ModelResult:
    output: TriageOutput
    input_tokens: int
    output_tokens: int
    elapsed_ms: int


class TriageFailed(Exception):
    """A safe failure code suitable for the investigation record."""


def priority_for(evidence: tuple[Evidence, ...]) -> str:
    severity = max(int(item.facts["severity"]) for item in evidence)
    if severity >= 10:
        return "high"
    return "medium" if severity >= 5 else "low"


def build_report(evidence: tuple[Evidence, ...], priority: str, output: TriageOutput) -> dict:
    by_ref = {item.reference: item for item in evidence}
    if output.evidence_reference not in by_ref:
        raise TriageFailed("invalid_evidence_reference")
    cited = by_ref[output.evidence_reference]
    highest = max(evidence, key=lambda item: int(item.facts["severity"]))

    return {
        "facts": [
            {"evidence_id": str(item.id), "event_id": str(item.event_id), **item.facts}
            for item in evidence
        ],
        "summary": {
            "text": output.summary,
            "evidence_ids": [str(cited.id)],
            "status": "inference",
        },
        "priority": priority,
        "priority_rationale": {
            "text": f"Highest selected alert severity: {highest.facts['severity']}.",
            "evidence_ids": [str(highest.id)],
            "status": "derived",
        },
        "missing_information": [output.missing_information],
        "follow_up": [output.follow_up],
        "unsupported_conclusions": [
            "The selected evidence does not establish malicious intent, compromise, or endpoint impact."
        ],
    }
