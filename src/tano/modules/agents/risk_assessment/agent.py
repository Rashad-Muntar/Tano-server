from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from tano.modules.agents.evidence import MAX_EVIDENCE, Evidence

EvidenceIDs = Annotated[list[UUID], Field(min_length=1, max_length=MAX_EVIDENCE)]


class SeverityRationale(BaseModel):
    model_config = ConfigDict(extra="forbid")

    text: str
    evidence_ids: EvidenceIDs


class AffectedAsset(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_name: Annotated[str, Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._-]+$")]
    evidence_ids: EvidenceIDs


class RiskAssessment(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["completed"] = "completed"
    proposed_severity: Annotated[int, Field(ge=0, le=16)]
    severity_rationale: SeverityRationale
    confidence: Literal["unknown"] = "unknown"
    confidence_rationale: str
    affected_assets: Annotated[list[AffectedAsset], Field(max_length=MAX_EVIDENCE)]
    uncertainties: list[str]
    limitations: list[str]
    follow_up: list[str]


def assess_risk(evidence: tuple[Evidence, ...]) -> RiskAssessment:
    if not 1 <= len(evidence) <= MAX_EVIDENCE:
        raise ValueError("Risk assessment requires a bounded investigation evidence snapshot")

    severity = max(int(item.facts["severity"]) for item in evidence)
    assets: dict[str, list[UUID]] = {}
    unnamed_alert = False
    for item in evidence:
        agent_name = item.facts.get("agent_name")
        if isinstance(agent_name, str) and agent_name:
            assets.setdefault(agent_name, []).append(item.id)
        else:
            unnamed_alert = True

    uncertainties = ["Malicious intent, compromise, and endpoint impact are undetermined."]
    if unnamed_alert:
        uncertainties.append("One or more selected alerts lack a stored Wazuh agent name.")
    return RiskAssessment(
        proposed_severity=severity,
        severity_rationale=SeverityRationale(
            text=f"Highest Wazuh severity in the selected alerts is {severity} of 16.",
            evidence_ids=[item.id for item in evidence if int(item.facts["severity"]) == severity],
        ),
        confidence_rationale="The selected Wazuh alerts alone cannot establish likelihood or impact.",
        affected_assets=[
            AffectedAsset(agent_name=name, evidence_ids=assets[name]) for name in sorted(assets)
        ],
        uncertainties=uncertainties,
        limitations=[
            f"The assessment covers up to {MAX_EVIDENCE} selected Wazuh alerts.",
            "Affected assets are agent names observed in those alerts. Endpoint impact is unverified.",
        ],
        follow_up=["Review authorized endpoint evidence to establish impact and scope."],
    )
