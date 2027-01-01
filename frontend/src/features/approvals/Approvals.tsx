import { useState } from 'react'
import { Badge, Notice, Pager, utc } from '../../components/common'
import { type Api, describeError, useRead } from '../../services/api'
import type { Approval, Session } from '../../types/dashboard'

export function Approvals({ api, session, enabled, showIncident, showAudit }: {
  api: Api; session: Session; enabled: boolean; showIncident: (id: string) => void; showAudit: (id: string) => void
}) {
  const [offset, setOffset] = useState(0)
  const [revision, refresh] = useState(0)
  const [selected, select] = useState('')
  const list = useRead<{ approvals: Approval[]; has_more: boolean }>(api, '/approvals?offset=' + offset, revision)
  const item = list?.data?.approvals.find(row => row.id === selected)
  const canReview = session.permissions.includes('approval:decide')

  return <>
    <div className="page-heading"><h1>Approvals</h1><button onClick={() => refresh(revision + 1)}>Refresh</button></div>
    <div className="panel">
      {!list ? <Notice>Loading approval history…</Notice> : list.error ? <Notice error>{list.error}</Notice>
        : !list.data?.approvals.length ? <Notice>No approval requests on this page.</Notice>
        : <div className="table-wrap"><table><thead><tr><th>Request</th><th>Requested by</th><th>Status</th><th>Expires</th><th>Verification</th></tr></thead>
          <tbody>{list.data.approvals.map(row => <tr key={row.id} className={row.id === selected ? 'selected' : ''}>
            <td><button className="link" onClick={() => select(row.id)}>{row.binding.target}<small>{row.id}</small></button></td>
            <td>{row.requested_by}</td><td><Badge value={row.status} /></td><td>{utc(row.expires_at)}</td><td>{row.execution ? <Badge value={row.execution.execution_status === 'running' ? 'outcome unknown' : row.execution.verification_status} /> : '—'}</td>
          </tr>)}</tbody></table></div>}
      <Pager offset={offset} more={list?.data?.has_more} change={next => { setOffset(next); select('') }} />
    </div>
    {item && <ApprovalDetails key={item.id} api={api} item={item} canDecide={canReview && item.requested_by !== session.id}
      canExecute={session.permissions.includes('playbook:execute')} enabled={enabled}
      refresh={() => refresh(revision + 1)} showIncident={showIncident} showAudit={showAudit}
      canReadIncident={session.permissions.includes('incident:read')} canReadAudit={session.permissions.includes('audit:read')} />}
  </>
}

function ApprovalDetails({ api, item, canDecide, canExecute, enabled, refresh, showIncident, showAudit, canReadIncident, canReadAudit }: {
  api: Api; item: Approval; canDecide: boolean; canExecute: boolean; enabled: boolean; refresh: () => void
  showIncident: (id: string) => void; showAudit: (id: string) => void; canReadIncident: boolean; canReadAudit: boolean
}) {
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState('')
  const [error, setError] = useState('')
  const binding = item.binding

  async function submit(operation: 'approved' | 'rejected' | 'execute' | 'reconcile') {
    setBusy(true)
    setError('')
    setMessage('')
    try {
      const decision = operation === 'approved' || operation === 'rejected'
      const command = decision ? { decision: operation, binding } : { binding }
      await api('/approvals/' + item.id + '/' + (decision ? 'decision' : operation), { method: 'POST', body: command })
      setMessage(decision ? 'Decision recorded.' : operation === 'reconcile' ? 'Verification checked.' : 'Simulator execution recorded.')
    } catch (failure) {
      setError(describeError(failure))
    } finally {
      refresh()
      setBusy(false)
    }
  }

  return <section className="panel detail" aria-label="Approval details">
    <div className="section-heading"><div><h2>Approval details</h2><code>{item.id}</code></div><Badge value={item.status} /></div>
    <dl>
      <div><dt>Action</dt><dd>{binding.action.replaceAll('_', ' ')}</dd></div>
      <div><dt>Target</dt><dd>{binding.target} / {binding.parameters.session_id}</dd></div>
      <div><dt>Rationale</dt><dd>{item.rationale}</dd></div><div><dt>Expected impact</dt><dd>{item.expected_impact}</dd></div>
      <div><dt>Incident precondition</dt><dd>{canReadIncident
        ? <button className="link" onClick={() => showIncident(binding.preconditions.incident_id)}>{binding.preconditions.incident_id}</button>
        : <code>{binding.preconditions.incident_id}</code>}</dd></div>
      <div><dt>Required incident version</dt><dd>{utc(binding.preconditions.incident_version)}</dd></div>
      <div><dt>Requested</dt><dd>{item.requested_by} · {utc(item.created_at)}</dd></div>
      <div><dt>Expires</dt><dd>{utc(item.expires_at)}</dd></div>
      {item.decision && <div><dt>Decision</dt><dd>{item.decision} by {item.decided_by} · {utc(item.decided_at)}</dd></div>}
    </dl>
    {canDecide && item.status === 'pending' && <div className="actions">
      <button className="primary" disabled={busy} onClick={() => void submit('approved')}>Approve simulation</button>
      <button disabled={busy} onClick={() => void submit('rejected')}>Reject request</button>
    </div>}
    {canExecute && item.status === 'approved' && !item.execution && <div className="actions">
      <button className="primary" disabled={busy || !enabled} onClick={() => void submit('execute')}>Run simulator</button>
      {!enabled && <span>Simulator execution is disabled.</span>}
    </div>}
    {canExecute && (item.decision === 'approved' && !item.execution || item.execution?.verification_status === 'unavailable') &&
      <button disabled={busy} onClick={() => void submit('reconcile')}>Check recorded outcome</button>}
    {item.execution && <div className="execution"><h3>Action outcome</h3>
      {item.execution.execution_status === 'running'
        ? <Notice error>Outcome unknown. Hold for manual reconciliation.</Notice>
        : <p>Executed by {item.execution.executed_by} · {utc(item.execution.finished_at)} · <Badge value={item.execution.verification_status} /></p>}
      {canReadAudit && <button onClick={() => showAudit(item.execution!.execution_correlation_id)}>View execution audit</button>}</div>}
    {message && <Notice>{message}</Notice>}{error && <Notice error>{error}</Notice>}
  </section>
}
