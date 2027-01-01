export type Session = { id: string; permissions: string[] }
export type Health = {
  postgres: string; redis: string; queue_depth: number | null; last_ingested_at?: string | null
  ingestion_lag_ms?: number | null; failed_investigations_24h?: number; last_model_ms?: number | null
  simulation_enabled: boolean
}
export type Incident = {
  id: string; title: string; description: string | null; source: string; asset_id: string; rule_id: string
  status: 'open' | 'closed'; severity: number; window_start: string; assignee_id: string | null
}
export type Evidence = {
  id: string; source: string; severity: number; occurred_at: string; agent_name: string
  rule_id: string; provider: string; channel: string; windows_event_id: string
}
export type IncidentDetail = Incident & { evidence: Evidence[]; has_more_evidence: boolean }
type Citation = { evidence_ids: string[] }
type Finding = Citation & { text: string; status: string; kind?: string; support?: string }
type Fact = {
  evidence_id: string; event_id: string; occurred_at: string; collected_at?: string
  source: string; severity: number; agent_name: string; rule_id: string; event_type: string
}
export type Report = {
  facts: Fact[]; summary: Finding; priority: string; priority_rationale: Finding
  inferences?: Finding[]; uncertainties?: Finding[]; unsupported_conclusions: string[]; missing_information: string[]
  follow_up: string[]
  timeline?: {
    events: { evidence_id: string; occurred_at: string; collected_at?: string; rule_id: string; event_type: string }[]
    contradictions: { evidence_id: string; kind: string; occurred_at: string; collected_at: string }[]
  }
  log_analysis?: { findings: (Citation & { pattern: string; rule_id: string; alert_count: number })[] }
  risk_assessment?: {
    proposed_severity: number; severity_rationale: Finding; confidence: string; confidence_rationale: string
    affected_assets: (Citation & { agent_name: string })[]; uncertainties: string[]; limitations: string[]
  }
}
export type Investigation = {
  id: string; status: 'queued' | 'running' | 'completed' | 'failed'; report: Report | null; error: string | null
  retryable: boolean; prior_failure: string | null
  model: string; started_at: string | null; finished_at: string | null; elapsed_ms: number | null
}
export type Binding = {
  action: string; target: string; parameters: { session_id: string }
  preconditions: { incident_id: string; incident_version: string }
}
export type Approval = {
  id: string; binding: Binding; status: string; requested_by: string; decided_by: string | null; decision: string | null
  rationale: string; expected_impact: string; created_at: string; expires_at: string; decided_at: string | null
  execution: { execution_status: "running" | "succeeded"; executed_by: string; finished_at: string | null; verification_status: string; execution_correlation_id: string } | null
}
export type AuditEntry = {
  id: string; occurred_at: string; actor_id: string; actor_type: string; action: string; outcome: string
  resource_type: string; resource_id: string | null; correlation_id: string; http_status: number | null
}
