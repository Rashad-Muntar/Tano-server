import { useState, type FormEvent } from 'react'
import { createRoot } from 'react-dom/client'
import { Badge, Notice, utc } from '../components/common'
import { Approvals } from '../features/approvals/Approvals'
import { Audit } from '../features/audit/Audit'
import { Incidents } from '../features/incidents/Incidents'
import { Investigations } from '../features/investigations/Investigation'
import { type Api, connect, describeError, useRead } from '../services/api'
import type { Health, Session } from '../types/dashboard'
import './style.css'

const pages = [
  { title: 'Incidents', permissions: ['incident:read'] },
  { title: 'Investigations', permissions: ['investigation:read'] },
  { title: 'Approvals', permissions: ['approval:decide', 'approval:request'] },
  { title: 'Audit history', permissions: ['audit:read'] },
] as const

type Page = typeof pages[number]['title']

function App() {
  const [connection, setConnection] = useState<{ api: Api; session: Session }>()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  async function signIn(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    const token = String(new FormData(form).get('token') ?? '').trim()
    form.reset()
    setBusy(true)
    setError('')
    try {
      const api = connect(token)
      const session = await api<Session>('/session')
      setConnection({ api, session })
    } catch (failure) {
      setError(describeError(failure))
    } finally {
      setBusy(false)
    }
  }

  if (connection) return <Dashboard {...connection} signOut={() => setConnection(undefined)} />
  return <main className="login"><section className="panel detail">
    <Brand /><h1>Analyst sign-in</h1>
    <form onSubmit={signIn}>
      <label>Analyst bearer token<input type="password" name="token" required minLength={32} maxLength={128} autoComplete="off" /></label>
      <button className="primary" disabled={busy} type="submit">{busy ? 'Signing in…' : 'Sign in'}</button>
    </form>
    {error && <Notice error>{error}</Notice>}
  </section></main>
}

function Brand() {
  return <div className="brand"><span className="mark" aria-hidden="true">T</span><strong>Tano AI</strong></div>
}

function Dashboard({ api, session, signOut }: { api: Api; session: Session; signOut: () => void }) {
  const allowed = pages.filter(page => page.permissions.some(permission => session.permissions.includes(permission)))
  const [page, open] = useState<Page | undefined>(() => allowed[0]?.title)
  const [incident, select] = useState('')
  const [trace, setTrace] = useState('')
  const showHealth = ['incident:read', 'approval:decide', 'audit:read'].some(permission => session.permissions.includes(permission))
  const health = useRead<Health>(api, showHealth ? '/dashboard-health' : null, 0, 15000)

  return <div className="layout">
    <aside>
      <Brand />
      <nav aria-label="Dashboard">{allowed.map(item =>
        <button key={item.title} aria-current={page === item.title ? 'page' : undefined} onClick={() => {
          if (item.title === 'Audit history') setTrace('')
          open(item.title)
        }}>{item.title}</button>)}</nav>
      <footer><span>{session.id}</span><button onClick={signOut}>Sign out</button></footer>
    </aside>
    <main className="workspace">
      {showHealth && <details className="health">
        <summary>Lab health {health?.data ? <Badge value={health.data.postgres === 'reachable' && health.data.redis === 'reachable' ? 'operational' : 'degraded'} />
          : health?.error ? <Badge value="unavailable" /> : <Badge value="checking" />}</summary>
        {health?.error && <Notice error>{health.error}</Notice>}
        {health?.data && <dl>
          <div><dt>PostgreSQL</dt><dd>{health.data.postgres}</dd></div><div><dt>Redis</dt><dd>{health.data.redis}</dd></div>
          <div><dt>Broker queue depth</dt><dd>{health.data.queue_depth ?? '—'}</dd></div>
          <div><dt>Failed investigations (24h)</dt><dd>{health.data.failed_investigations_24h ?? '—'}</dd></div>
          <div><dt>Latest Wazuh ingestion</dt><dd>{utc(health.data.last_ingested_at)}</dd></div>
          <div><dt>Latest ingestion lag</dt><dd>{health.data.ingestion_lag_ms == null ? '—' : health.data.ingestion_lag_ms + ' ms'}</dd></div>
          <div><dt>Latest model latency</dt><dd>{health.data.last_model_ms == null ? '—' : health.data.last_model_ms + ' ms'}</dd></div>
          <div><dt>Simulator</dt><dd>{health.data.simulation_enabled ? 'Enabled' : 'Disabled'}</dd></div>
        </dl>}
      </details>}
      {page === 'Incidents' && <Incidents api={api} session={session} selected={incident} select={select} investigate={() => open('Investigations')} />}
      {page === 'Investigations' && <Investigations key={incident} api={api} id={incident} canStart={session.permissions.includes('investigation:start')} />}
      {page === 'Approvals' && <Approvals api={api} session={session} enabled={health?.data?.simulation_enabled ?? false}
        showIncident={id => { select(id); open('Incidents') }} showAudit={id => { setTrace(id); open('Audit history') }} />}
      {page === 'Audit history' && <Audit key={trace} api={api} initialTrace={trace} />}
      {!page && <Notice>Your analyst credentials have no dashboard permissions.</Notice>}
    </main>
  </div>
}

createRoot(document.getElementById('root')!).render(<App />)
