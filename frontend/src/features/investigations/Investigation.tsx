import { useState } from 'react'
import { Badge, Notice, utc } from '../../components/common'
import { type Api, describeError, useRead } from '../../services/api'
import type { Investigation, Report } from '../../types/dashboard'

function pending(run: Investigation) {
  return run.status === 'queued' || run.status === 'running'
}

export function Investigations({ api, id, canStart }: { api: Api; id: string; canStart: boolean }) {
  const [revision, refresh] = useState(0)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const path = id ? '/incidents/' + id + '/investigations' : null
  const read = useRead<Investigation>(api, path, revision, 3000, pending)
  const run = read?.data

  async function start() {
    if (!path) return
    setBusy(true)
    setError('')
    try {
      await api(run?.retryable ? path + '/retry' : path, { method: 'POST' })
    } catch (failure) {
      setError(describeError(failure))
    } finally {
      refresh(revision + 1)
      setBusy(false)
    }
  }

  return <>
    <div className="page-heading"><h1>Investigations</h1><button disabled={!id} onClick={() => refresh(revision + 1)}>Refresh</button></div>
    {!id ? <Notice>Select an incident to view or start its investigation.</Notice> : <section className="panel detail">
      <div className="section-heading"><div><h2>Incident investigation</h2><code>{id}</code></div>{run && <Badge value={run.status} />}</div>
      {!read ? <Notice>Loading investigation…</Notice> : read.missing ? <Notice>No investigation has been started.</Notice>
        : read.error ? <Notice error>{read.error}</Notice> : run && <>
          <p><strong>{run.model}</strong> · Started {utc(run.started_at)} · Finished {utc(run.finished_at)}
            {run.elapsed_ms !== null && ' · Model latency ' + run.elapsed_ms + ' ms'}</p>
          {pending(run) && <Notice>{run.status === 'queued' ? 'Waiting for the worker.' : 'Analyzing stored evidence.'}</Notice>}
          {run.error && <Notice error>{run.error.replaceAll('_', ' ')}</Notice>}
          {run.prior_failure && <p>Previous attempt failed: {run.prior_failure.replaceAll('_', ' ')}.</p>}
        </>}
      {canStart && (read?.missing || run?.status === 'queued' || run?.retryable) &&
        <button className="primary" disabled={busy} onClick={() => void start()}>{run?.retryable ? 'Retry investigation' : run ? 'Requeue investigation' : 'Start investigation'}</button>}
      {error && <Notice error>{error}</Notice>}
    </section>}
    {run?.report && <InvestigationReport report={run.report} />}
  </>
}

function InvestigationReport({ report }: { report: Report }) {
  const [highlighted, highlight] = useState('')
  const risk = report.risk_assessment
  function citations(ids: string[]) {
    return ids.map(id => {
      const position = report.facts.findIndex(fact => fact.evidence_id === id)
      return position === -1 ? null : <button key={id} className="citation" onClick={() => {
        highlight(id)
        const evidence = document.getElementById('evidence-' + id)
        evidence?.focus()
      }}>Evidence {position + 1}</button>
    })
  }

  return <div className="report">
    <section className="panel detail"><h2>Timeline</h2>
      {report.timeline ? <>
        <ol className="timeline">{report.timeline.events.map(event => <li key={event.evidence_id}>
          <strong>{utc(event.occurred_at)}</strong> · {event.event_type} · Rule {event.rule_id} {citations([event.evidence_id])}
          <small>Collected {utc(event.collected_at)}</small>
        </li>)}</ol>
        {report.timeline.contradictions.map(item => <p key={item.evidence_id} className="notice error">
          Event time follows evidence collection. {citations([item.evidence_id])}</p>)}
      </> : <Notice>No timeline was stored for this run.</Notice>}
    </section>
    <section className="panel detail"><h2>Facts and stored evidence</h2>
      {report.facts.map((item, index) => <article key={item.evidence_id} id={'evidence-' + item.evidence_id}
        tabIndex={-1} className={'fact' + (highlighted === item.evidence_id ? ' highlighted' : '')}>
        <h3>Evidence {index + 1}</h3><p>{item.source} · {item.agent_name || 'Unknown agent'} · Rule {item.rule_id} · Severity {item.severity}</p>
        <dl><div><dt>Evidence ID</dt><dd><code>{item.evidence_id}</code></dd></div><div><dt>Stored event ID</dt><dd><code>{item.event_id}</code></dd></div>
          <div><dt>Occurred</dt><dd>{utc(item.occurred_at)}</dd></div><div><dt>Collected</dt><dd>{utc(item.collected_at)}</dd></div></dl>
      </article>)}
    </section>
    <section className="panel detail"><h2>Findings and inferences</h2>
      <p>Priority <Badge value={report.priority} /></p>
      {(report.inferences ?? [report.summary, report.priority_rationale]).map((item, index) =>
        <p key={index}>{item.kind && <strong>{item.kind.replaceAll('_', ' ')} · </strong>}{item.text} <Badge value={item.support ?? item.status} /> {citations(item.evidence_ids)}</p>)}
      {report.log_analysis?.findings.map(item => <p key={item.rule_id}>
        {item.alert_count} stored {item.alert_count === 1 ? 'alert' : 'alerts'} for rule {item.rule_id} {citations(item.evidence_ids)}
      </p>)}
    </section>
    {risk && <section className="panel detail"><h2>Risk assessment</h2>
      <p>Proposed severity <Badge value={String(risk.proposed_severity)} /> · Confidence <Badge value={risk.confidence} /></p>
      <p>{risk.severity_rationale.text} {citations(risk.severity_rationale.evidence_ids)}</p>
      <p>{risk.confidence_rationale}</p>
      <h3>Affected assets</h3>
      {risk.affected_assets.length ? <ul>{risk.affected_assets.map(asset => <li key={asset.agent_name}>{asset.agent_name} {citations(asset.evidence_ids)}</li>)}</ul> : <p>No assets identified by name.</p>}
      <ul>{[...risk.uncertainties, ...risk.limitations].map(text => <li key={text}>{text}</li>)}</ul>
    </section>}
    <section className="panel detail"><h2>Uncertainties</h2>
      <ul>{(report.uncertainties ?? report.unsupported_conclusions.map(text => ({ text, evidence_ids: [] }))).map(item =>
        <li key={item.text}>{item.text} {citations(item.evidence_ids)}</li>)}</ul>
      <h3>Missing information</h3><ul>{report.missing_information.map(text => <li key={text}>{text}</li>)}</ul>
      <h3>Follow-up</h3><ul>{report.follow_up.map(text => <li key={text}>{text}</li>)}</ul>
    </section>
  </div>
}
