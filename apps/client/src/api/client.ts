import type { ApiErrorBody } from './types.ts'

/**
 * The fetch layer for the local API. Every call carries the access token in
 * the Authorization header (never in a URL). The page gets the token by
 * trading the one-time ticket `overlobby open` puts in the URL fragment, then
 * keeps it in sessionStorage (gone when the tab closes), and in memory, which
 * is all there is where sessionStorage can't be used.
 */

const TOKEN_KEY = 'overlobby.token'
const TICKET = /^#ticket=([0-9a-f]{64})$/

/** How long the agent has to answer, unless a call says otherwise. */
export const TIMEOUT_MS = 8000

/**
 * stopped: no answer at all (Overlobby is not running). stopping: it runs, but
 * its core did not answer in time (busy, or closing). timeout: the request got
 * no answer in time.
 */
export type ClientErrorCode = 'stopped' | 'unauthorized' | 'stopping' | 'timeout' | 'unexpected' | (string & {})

export class LocalApiError extends Error {
  readonly status: number
  readonly code: ClientErrorCode

  constructor(status: number, code: ClientErrorCode, message: string) {
    super(message)
    this.name = 'LocalApiError'
    this.status = status
    this.code = code
  }
}

/** What went wrong, for the words about it. */
export const codeOf = (error: unknown): ClientErrorCode => (error instanceof LocalApiError ? error.code : 'unexpected')

/** It runs, but did not answer in time: it may still be serving players. */
export const isBusy = (e: unknown): boolean => e instanceof LocalApiError && (e.code === 'stopping' || e.code === 'timeout')

// ---------------------------------------------------------------- access

/**
 * loading: the link's ticket is being traded. ok: we have a token. no_link:
 * opened without a link. link_used: the agent refused the link's ticket.
 * expired: the agent refused the token. no_answer: the ticket could not be
 * traded (no answer, or refused for another reason); `retryLink` tries again
 * with the same ticket.
 */
export type Access = 'loading' | 'ok' | 'no_link' | 'link_used' | 'expired' | 'no_answer'

let access: Access = 'loading'
/** The link's ticket, kept until it is traded: the fragment is gone by then. */
let ticket: string | null = null
/** The token, also where sessionStorage can't keep it. */
let held: string | null = null
const listeners = new Set<() => void>()
const tokenListeners = new Set<() => void>()

function setAccess(a: Access) {
  if (a === access) return
  access = a
  listeners.forEach((l) => l())
}

export function getAccess(): Access {
  return access
}

export function subscribeAccess(l: () => void): () => void {
  listeners.add(l)
  return () => listeners.delete(l)
}

/**
 * Hears of a new token, before the page shows that it is in: whatever was
 * cached belongs to the session before it, maybe another run of the host app.
 */
export function onNewToken(l: () => void): () => void {
  tokenListeners.add(l)
  return () => tokenListeners.delete(l)
}

function token(): string | null {
  try {
    const t = sessionStorage.getItem(TOKEN_KEY)
    if (t) return t
  } catch {
    // No storage: the one in memory.
  }
  return held
}

function keepToken(t: string) {
  held = t
  try {
    sessionStorage.setItem(TOKEN_KEY, t)
  } catch {
    // Kept in memory only: a reload needs a new link.
  }
  tokenListeners.forEach((l) => l())
}

/** Forgets `t`, and only `t`: a newer token stays. */
function dropToken(t: string) {
  if (held === t) held = null
  try {
    if (sessionStorage.getItem(TOKEN_KEY) === t) sessionStorage.removeItem(TOKEN_KEY)
  } catch {
    // Nothing stored.
  }
}

/**
 * Runs once at start-up. Trades a `#ticket=` from the URL for the token,
 * and removes the fragment from the address bar and history either way.
 * The same happens when a link is opened in this tab later.
 */
export async function bootstrap(): Promise<Access> {
  // A new link opened in this tab only changes the fragment: nothing reloads.
  window.removeEventListener('hashchange', onHash)
  window.addEventListener('hashchange', onHash)
  takeTicket()
  return retryLink()
}

function onHash() {
  if (takeTicket()) void retryLink()
}

/** Takes a ticket out of the address bar and history; false: there was none. */
function takeTicket(): boolean {
  const m = TICKET.exec(window.location.hash)
  if (window.location.hash) {
    history.replaceState(history.state, '', window.location.pathname + window.location.search)
  }
  if (m?.[1]) ticket = m[1]
  return Boolean(m?.[1])
}

interface Answer {
  status: number
  ok: boolean
  /** The JSON body; undefined when there was none, or it wasn't JSON. */
  body: unknown
}

/**
 * One call, its answer and body, within `timeoutMs`; `outer` (React Query's)
 * may cancel it sooner. Throws `stopped` without an answer, `timeout` without
 * one in time, and the abort itself when `outer` cancelled it.
 */
async function exchange(path: string, init: RequestInit, timeoutMs: number, outer?: AbortSignal): Promise<Answer> {
  const c = new AbortController()
  let late = false
  const timer = setTimeout(() => {
    late = true
    c.abort()
  }, timeoutMs)
  const cancel = () => c.abort()
  if (outer?.aborted) c.abort()
  outer?.addEventListener('abort', cancel)
  try {
    const res = await fetch(path, { ...init, cache: 'no-store', credentials: 'omit', signal: c.signal })
    const text = await res.text()
    let body: unknown
    try {
      body = text ? JSON.parse(text) : undefined
    } catch {
      body = undefined
    }
    return { status: res.status, ok: res.ok, body }
  } catch (e) {
    // A cancelled poll: React Query drops it.
    if (outer?.aborted) throw e
    if (late) throw new LocalApiError(0, 'timeout', 'Overlobby did not answer in time.')
    throw new LocalApiError(0, 'stopped', 'Overlobby is not answering.')
  } finally {
    clearTimeout(timer)
    outer?.removeEventListener('abort', cancel)
  }
}

/**
 * Trades the kept ticket for the token. Only a 401 means the ticket is spent.
 * A reloaded tab still has its token, so a spent or untraded ticket does not matter there.
 */
export async function retryLink(): Promise<Access> {
  const t = ticket
  if (!t) {
    setAccess(token() ? 'ok' : 'no_link')
    return access
  }
  let res: Answer | null = null
  try {
    res = await exchange('/local/v1/session', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ ticket: t }) }, TIMEOUT_MS)
  } catch {
    // No answer: the ticket may still be good.
  }
  const got = res?.ok ? (res.body as { token?: unknown } | undefined)?.token : undefined
  if (typeof got === 'string' && got) {
    if (ticket === t) ticket = null
    keepToken(got)
    setAccess('ok')
    return access
  }
  if (res?.status === 401 && ticket === t) ticket = null
  setAccess(token() ? 'ok' : res?.status === 401 ? 'link_used' : 'no_answer')
  return access
}

// -------------------------------------------------------------- requests

async function request<T>(method: 'GET' | 'POST', path: string, body?: unknown, signal?: AbortSignal, timeoutMs = TIMEOUT_MS): Promise<T> {
  const t = token()
  if (!t) {
    setAccess('no_link')
    throw new LocalApiError(401, 'unauthorized', 'No access token.')
  }
  const headers: Record<string, string> = { authorization: `Bearer ${t}` }
  if (body !== undefined) headers['content-type'] = 'application/json'
  const res = await exchange(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) }, timeoutMs, signal)
  if (res.ok) {
    if (res.body === undefined) throw new LocalApiError(res.status, 'unexpected', 'The answer was not JSON.')
    return res.body as T
  }
  const e = (res.body as Partial<ApiErrorBody> | undefined)?.error
  const code: ClientErrorCode = typeof e?.code === 'string' ? e.code : 'unexpected'
  const message = typeof e?.message === 'string' ? e.message : `HTTP ${res.status}`
  // Only the token this call sent was refused: one traded since then stays.
  if (res.status === 401) {
    const now = token()
    if (now === t || now === null) {
      dropToken(t)
      setAccess('expired')
    }
  }
  throw new LocalApiError(res.status, code, message)
}

/** `signal`: React Query's, so that a cancelled poll stops. */
export const get = <T>(path: string, signal?: AbortSignal, timeoutMs?: number) => request<T>('GET', path, undefined, signal, timeoutMs)
export const post = <T>(path: string, body: unknown = {}, timeoutMs?: number) => request<T>('POST', path, body, undefined, timeoutMs)

// ------------------------------------------------------- the Windows app

declare global {
  interface Window {
    /** The Windows app's window (crates/app/src/window.rs); absent in a browser. */
    ipc?: { postMessage(message: string): void }
  }
}

/** How often a page without access asks the Windows app for a link again. */
export const ASK_AGAIN_MS = 15_000

/**
 * In the Windows app, tells it that this page needs a new link, as its 401
 * watcher does (crates/app/src/window.rs). False in a browser, where the host
 * runs `overlobby open`.
 */
export function askAppForLink(): boolean {
  if (typeof window.ipc?.postMessage !== 'function') return false
  window.ipc.postMessage('expired')
  return true
}

/** Test-only (src/test/setup.ts): forget the token, ticket and access state between tests. */
export function resetClient() {
  try {
    sessionStorage.removeItem(TOKEN_KEY)
  } catch {
    // Nothing stored.
  }
  held = null
  ticket = null
  access = 'loading'
  tokenListeners.clear()
}
