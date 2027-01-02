from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import datetime
from typing import NotRequired, TypedDict
from uuid import UUID

from langgraph.graph import END, START, StateGraph

from tano.modules.agents.evidence import MAX_EVIDENCE, Evidence
from tano.modules.agents.investigation.timeline import build_timeline
from tano.modules.agents.log_analysis.agent import analyze_logs
from tano.modules.agents.risk_assessment.agent import assess_risk
from tano.modules.agents.triage.agent import (
    ModelResult, TriageFailed, build_report, priority_for,
)
from tano.modules.investigation.application.report import assemble_report

RECOVERABLE_ERRORS = frozenset({"model_unavailable", "model_timeout", "worker_interrupted"})

InferTriage = Callable[[tuple[Evidence, ...], str], ModelResult]


class InvestigationNotFound(Exception):
    """The requested incident or investigation does not exist."""


class InvestigationIneligible(Exception):
    """Only open incidents with linked evidence can start triage."""


class InvestigationRetryConflict(Exception):
    """The investigation cannot be recovered safely."""


class InvestigationUnavailable(Exception):
    """The investigation transaction could not be confirmed."""


@dataclass(frozen=True, slots=True)
class Investigation:
    id: UUID
    incident_id: UUID
    status: str
    model: str
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    report: dict | None
    error: str | None
    input_tokens: int | None
    output_tokens: int | None
    elapsed_ms: int | None
    prior_failure: str | None = None

    @property
    def retryable(self) -> bool:
        return self.status == "failed" and self.prior_failure is None and self.error in RECOVERABLE_ERRORS


@dataclass(frozen=True, slots=True)
class TriageReport:
    report: dict
    input_tokens: int
    output_tokens: int
    elapsed_ms: int


class TriageState(TypedDict):
    evidence: tuple[Evidence, ...]
    result: NotRequired[TriageReport]


def run_triage(evidence: tuple[Evidence, ...], infer: InferTriage) -> TriageReport:
    if not 1 <= len(evidence) <= MAX_EVIDENCE:
        raise TriageFailed("invalid_evidence_scope")

    def triage(state: TriageState) -> dict:
        selected = state["evidence"]
        priority = priority_for(selected)
        model = infer(selected, priority)
        return {"result": TriageReport(
            build_report(selected, priority, model.output),
            model.input_tokens,
            model.output_tokens,
            model.elapsed_ms,
        )}

    def log_analysis(state: TriageState) -> dict:
        result = state["result"]
        findings = analyze_logs(state["evidence"]).model_dump(mode="json")
        return {"result": replace(result, report={**result.report, "log_analysis": findings})}

    def evidence_correlation(state: TriageState) -> dict:
        result = state["result"]
        timeline = build_timeline(state["evidence"]).model_dump(mode="json")
        return {"result": replace(result, report={**result.report, "timeline": timeline})}

    def risk_assessment(state: TriageState) -> dict:
        result = state["result"]
        assessment = assess_risk(state["evidence"]).model_dump(mode="json")
        return {"result": replace(result, report={**result.report, "risk_assessment": assessment})}

    graph = StateGraph(TriageState)
    graph.add_node("triage", triage)
    graph.add_edge(START, "triage")
    graph.add_node("log_analysis", log_analysis)
    graph.add_edge("triage", "log_analysis")
    graph.add_node("evidence_correlation", evidence_correlation)
    graph.add_edge("log_analysis", "evidence_correlation")
    graph.add_node("risk_assessment", risk_assessment)
    graph.add_edge("evidence_correlation", "risk_assessment")
    graph.add_edge("risk_assessment", END)
    result = graph.compile().invoke({"evidence": evidence}, config={"recursion_limit": 6})["result"]
    return replace(result, report=assemble_report(evidence, result.report))
