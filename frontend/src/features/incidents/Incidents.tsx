import { useState, type FormEvent } from 'react'
import { Badge, Notice, Pager, utc } from '../../components/common'
import { type Api, describeError, useRead } from '../../services/api'
import type { Approval, Incident, IncidentDetail, Session } from '../../types/dashboard'

export function Incidents({ api, session, selected, select, investigate }: {
  api: Api; session: Session; selected: string; select: (id: string) => void; investigate: () => void
}) {
  const [filters, setFilters] = useState('')
  const [offset, setOffset] = useState(0)
  const [revision, refresh] = useState(0)
  const path = '/incidents?offset=' + offset + filters
  const list = useRead<{ incidents: Incident[]; has_more: boolean }>(api, path, revision)

  function filter(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const parameters = new URLSearchParams()
    for (const [key, value] of new FormData(event.currentTarget)) {
      if (typeof value === 'string' && value) {
        parameters.set(key, key === 'since' || key === 'until' ? new Date(value).toISOString() : value)
      }
    }
    setFilters(parameters.size ? '&' + parameters.toString() : '')
    setOffset(0)
    refresh(revision + 1)
  }

  return <>
    <div className="page-heading"><h1>Incidents</h1><button onClick={() => refresh(revision + 1)}>Refresh</button></div>
    <form className="filters" onSubmit={filter} onReset={() => { setFilters(''); setOffset(0) }}>
      <label>Source<select name="source"><option value="">All</option><option value="wazuh">Wazuh</option></select></label>
      <label>Asset ID<input name="asset_id" pattern="[0-9]{1,16}" placeholder="e.g. 001" /></label>
      <label>Severity<input name="severity" type="number" min="0" max="16" placeholder="0–16" /></label>
      <label>Status<select name="status"><option value="">All</option><option>open</option><option>closed</option></select></label>
      <label>From (local)<input name="since" type="datetime-local" /></label>
      <label>To (local)<input name="until" type="datetime-local" /></label>
      <div className="actions"><button className="primary" type="submit">Apply</button><button type="reset">Clear</button></div>
    </form>
    <div className="panel">
      {!list ? <Notice>Loading incidents…</Notice> : list.error ? <Notice error>{list.error}</Notice>
        : !list.data?.incidents.length ? <Notice>No incidents match these filters.</Notice> :
          <div className="table-wrap"><table><thead><tr><th>Incident</th><th>Source</th><th>Asset</th><th>Severity</th><th>Status</th><th>Window start</th></tr></thead>
            <tbody>{list.data.incidents.map(item => <tr key={item.id} className={selected === item.id ? 'selected' : ''}>
              <td><button className="link" onClick={() => select(item.id)}>{item.title}<small>{item.id}</small></button></td>
              <td>{item.source}</td><td>{item.asset_id}</td><td><Badge value={String(item.severity)} /></td>
              <td><Badge value={item.status} /></td><td>{utc(item.window_start)}</td>
            </tr>)}</tbody></table></div>}
      <Pager offset={offset} more={list?.data?.has_more} change={setOffset} />
    </div>
    {selected && <Details key={selected} api={api} session={session} id={selected} revision={revision} investigate={investigate} />}
  </>
}

function Details({ api, session, id, revision, investigate }: {
  api: Api; session: Session; id: string; revision: number; investigate: () => void
}) {
  const [offset, setOffset] = useState(0)
  const [busy, setBusy] = useState(false)
  const [receipt, setReceipt] = useState('')
  const [error, setError] = useState('')
  const read = useRead<IncidentDetail>(api, '/incidents/' + id + '?evidence_offset=' + offset, revision)
  const incident = read?.data

  async function requestApproval() {
    setBusy(true)
    setError('')
    try {
      const approval = await api<Approval>('/incidents/' + id + '/approvals', { method: 'POST' })
      setReceipt(approval.id)
    } catch (failure) {
      setError(describeError(failure))
    } finally {
      setBusy(false)
    }
  }

  return <section className="panel detail" aria-label="Incident details">
    {!read ? <Notice>Loading incident…</Notice> : read.error ? <Notice error>{read.error}</Notice> : incident && <>
      <div className="section-heading"><div><h2>{incident.title}</h2><code>{incident.id}</code></div><Badge value={incident.status} /></div>
      <p>Asset <strong>{incident.asset_id}</strong> · Rule <strong>{incident.rule_id}</strong> · Severity <strong>{incident.severity}</strong> · Assignee <strong>{incident.assignee_id ?? 'Unassigned'}</strong></p>
      {incident.description && <p>{incident.description}</p>}
      <div className="actions">
        {session.permissions.includes('investigation:read') && <button className="primary" onClick={investigate}>Open investigation</button>}
        {incident.status === 'open' && session.permissions.includes('approval:request') &&
          <button disabled={busy || !!receipt} onClick={() => void requestApproval()}>Request simulator approval</button>}
      </div>
      {receipt && <Notice>Approval requested. Open Approvals to track {receipt}.</Notice>}
      {error && <Notice error>{error}</Notice>}
      <h3>Linked evidence</h3>
      {incident.evidence.length ? <div className="table-wrap"><table><thead><tr><th>Event</th><th>Agent</th><th>Channel</th><th>Severity</th><th>Occurred</th></tr></thead>
        <tbody>{incident.evidence.map(event => <tr key={event.id}><td><code>{event.id}</code><small>{event.provider} · Rule {event.rule_id} · Event {event.windows_event_id}</small></td>
          <td>{event.agent_name || '—'}</td><td>{event.channel}</td><td>{event.severity}</td><td>{utc(event.occurred_at)}</td></tr>)}</tbody>
      </table></div> : <Notice>No linked events on this page.</Notice>}
      <Pager offset={offset} more={incident.has_more_evidence} change={setOffset} />
    </>}
  </section>
}
