import type { ReactNode } from 'react'

export function utc(value?: string | null) {
  return value ? new Date(value).toISOString().slice(0, 19).replace('T', ' ') + ' UTC' : '—'
}

export function Badge({ value }: { value: string }) {
  return <span className="badge" data-value={value}>{value.replaceAll('_', ' ')}</span>
}

export function Notice({ children, error = false }: { children: ReactNode; error?: boolean }) {
  return <p className={error ? 'notice error' : 'notice'} role={error ? 'alert' : 'status'}>{children}</p>
}

export function Pager({ offset, more, change }: { offset: number; more?: boolean; change: (next: number) => void }) {
  if (!offset && !more) return null
  return <div className="pager">
    <button disabled={!offset} onClick={() => change(offset - 50)}>Previous</button>
    <span>Page {offset / 50 + 1}</span>
    <button disabled={!more || offset >= 10000} onClick={() => change(offset + 50)}>Next</button>
  </div>
}
