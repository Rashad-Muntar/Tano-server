import { useEffect, useState } from 'react'

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message)
  }
}

export type Api = <T>(path: string, options?: { method?: 'POST'; body?: unknown; signal?: AbortSignal }) => Promise<T>

export function connect(token: string): Api {
  return async <T>(path: string, options?: { method?: 'POST'; body?: unknown; signal?: AbortSignal }) => {
    const headers: Record<string, string> = { Authorization: 'Bearer ' + token }
    if (options?.body !== undefined) headers['Content-Type'] = 'application/json'
    const response = await fetch('/api/v1' + path, {
      method: options?.method,
      body: options?.body === undefined ? undefined : JSON.stringify(options.body),
      signal: options?.signal,
      headers,
      cache: 'no-store',
      redirect: 'error',
    })
    if (!response.ok) {
      const body = await response.json().catch(() => ({}))
      const code = body.error ?? body.detail
      throw new ApiError(response.status, typeof code === 'string' ? code.replaceAll('_', ' ') : 'Request failed (HTTP ' + response.status + ')')
    }
    return await response.json() as T
  }
}

export function useRead<T>(api: Api, path: string | null, revision = 0, interval = 0, shouldPoll?: (data: T) => boolean) {
  const [state, setState] = useState<{ path: string; data?: T; error?: string; missing?: boolean }>()
  useEffect(() => {
    if (!path) return
    const controller = new AbortController()
    let timer: number
    async function load(resource: string) {
      let pollAgain = interval > 0
      try {
        const data = await api<T>(resource, { signal: controller.signal })
        if (!controller.signal.aborted) setState({ path: resource, data })
        if (shouldPoll) pollAgain = pollAgain && shouldPoll(data)
      } catch (error) {
        if (shouldPoll) pollAgain = false
        if (!controller.signal.aborted) {
          setState({ path: resource, error: describeError(error), missing: error instanceof ApiError && error.status === 404 })
        }
      }
      if (pollAgain && !controller.signal.aborted) timer = window.setTimeout(() => void load(resource), interval)
    }
    void load(path)
    return () => { controller.abort(); window.clearTimeout(timer) }
  }, [api, path, revision, interval, shouldPoll])
  return path && state?.path === path ? state : undefined
}

export function describeError(error: unknown) {
  return error instanceof ApiError ? error.message : 'Could not reach the dashboard API.'
}
