import { vi } from 'vitest'
import { MockAgent } from '../../mock/api.ts'

export interface Call {
  method: string
  path: string
  headers: Record<string, string | undefined>
  body: string
}

/** The mock agent the current test talks to, and every call it saw. */
export let agent = new MockAgent()
export let calls: Call[] = []

/** Replaces fetch with one that answers from a fresh MockAgent. */
export function installMockFetch() {
  agent = new MockAgent()
  calls = []
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: RequestInfo | URL, init: RequestInit = {}) => {
      const path = typeof input === 'string' ? input : input instanceof URL ? input.pathname + input.search : input.url
      const headers: Record<string, string | undefined> = {}
      new Headers(init.headers).forEach((v, k) => (headers[k] = v))
      // What a browser adds to a request from this page.
      headers['sec-fetch-site'] ??= 'same-origin'
      if (init.method && init.method !== 'GET' && init.method !== 'HEAD') headers.origin ??= window.location.origin
      const call = { method: init.method ?? 'GET', path, headers, body: typeof init.body === 'string' ? init.body : '' }
      calls.push(call)
      const r = agent.handle(call)
      if (r.dropped) throw new TypeError('Failed to fetch')
      // No answer until the caller gives up.
      if (r.hang) {
        return new Promise<Response>((_, reject) => {
          const gone = () => reject(new DOMException('The operation was aborted.', 'AbortError'))
          if (init.signal?.aborted) gone()
          init.signal?.addEventListener('abort', gone)
        })
      }
      return new Response(r.status === 204 ? null : JSON.stringify(r.body), {
        status: r.status,
        headers: { 'content-type': 'application/json' },
      })
    }),
  )
}
