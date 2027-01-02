import { useState, type FormEvent } from 'react'
import { Badge, Notice, utc } from '../../components/common'
import { type Api, useRead } from '../../services/api'
import type { AuditEntry } from '../../types/dashboard'

export function Audit({ api, initialTrace }: { api: Api; initialTrace: string }) {
  const [trace, setTrace] = useState(initialTrace)
  const [revision, refresh] = useState(0)
  const query = trace ? '?correlation_id=' + encodeURIComponent(trace) : ''
  const list = useRead<{ events: AuditEntry[] }>(api, '/audit-events' + query, revision)

  function filter(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setTrace(String(new FormData(event.currentTarget).get('trace') ?? '').trim())
    refresh(revision + 1)
  }

  return <>
    <div className="page-heading"><h1>Audit history</h1><button onClick={() => refresh(revision + 1)}>Refresh</button></div>
    <form className="filters" onSubmit={filter}>
      <label>Correlation ID<input key={initialTrace} autoComplete="off" name="trace" defaultValue={initialTrace} maxLength={36} size={36} /></label>
      <button className="primary">Apply</button>
    </form>
    <div className="panel">
      {!list ? <Notice>Loading audit history…</Notice> : list.error ? <Notice error>{list.error}</Notice>
        : !list.data?.events.length ? <Notice>No audit events match this filter.</Notice>
        : <div className="table-wrap"><table><thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Resource</th><th>Outcome</th><th>Correlation ID</th></tr></thead>
          <tbody>{list.data.events.map(item => <tr key={item.id}>
            <td>{utc(item.occurred_at)}</td><td>{item.actor_id}<small>{item.actor_type}</small></td><td>{item.action}</td>
            <td>{item.resource_type}<small>{item.resource_id}</small></td><td><Badge value={item.outcome} />{item.http_status && <small>HTTP {item.http_status}</small>}</td>
            <td><code>{item.correlation_id}</code></td>
          </tr>)}</tbody></table></div>}
    </div>
  </>
}
