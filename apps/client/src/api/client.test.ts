import { describe, expect, it, vi } from 'vitest'
import { MOCK_TICKET, MOCK_TOKEN } from '../../mock/api.ts'
import { agent, calls } from '../test/mock-fetch.ts'
import { ASK_AGAIN_MS, askAppForLink, bootstrap, get, getAccess, isBusy, LocalApiError, onNewToken, resetClient, retryLink, TIMEOUT_MS } from './client.ts'

/** The token the agent gave for a link: a new one each time. */
const traded = () => {
  const t = sessionStorage.getItem('overlobby.token')
  expect(t).toMatch(/^[0-9a-f]{64}$/)
  expect(t).not.toBe(MOCK_TOKEN)
  expect(agent.sessions.has(t!)).toBe(true)
  return t!
}

describe('access token', () => {
  it('trades the link’s ticket for the token and clears the fragment', async () => {
    history.replaceState(null, '', `/connection#ticket=${MOCK_TICKET}`)
    expect(await bootstrap()).toBe('ok')
    expect(window.location.hash).toBe('')
    expect(window.location.pathname).toBe('/connection')
    const token = traded()
    expect(JSON.stringify({ ...localStorage })).not.toContain(token)
    const exchange = calls.find((c) => c.path === '/local/v1/session')!
    expect(exchange.method).toBe('POST')
    expect(exchange.body).toContain(MOCK_TICKET)
    expect(exchange.headers['content-type']).toBe('application/json')
  })

  it('says so when the link was already used', async () => {
    history.replaceState(null, '', `/#ticket=${'0'.repeat(64)}`)
    expect(await bootstrap()).toBe('link_used')
    expect(window.location.hash).toBe('')
  })

  it('calls a link used only when the agent says so, and tries the same one again otherwise', async () => {
    history.replaceState(null, '', `/#ticket=${MOCK_TICKET}`)
    agent.stopped = true
    expect(await bootstrap()).toBe('no_answer')
    expect(window.location.hash).toBe('')
    agent.stopped = false
    expect(await retryLink()).toBe('ok')
    traded()
  })

  it('uses a link once', async () => {
    history.replaceState(null, '', `/#ticket=${MOCK_TICKET}`)
    expect(await bootstrap()).toBe('ok')
    // Another tab: no token yet.
    resetClient()
    history.replaceState(null, '', `/#ticket=${MOCK_TICKET}`)
    expect(await bootstrap()).toBe('link_used')
    const fresh = agent.newTicket()
    history.replaceState(null, '', `/#ticket=${fresh}`)
    expect(await bootstrap()).toBe('ok')
  })

  it('keeps the token in memory where sessionStorage can’t', async () => {
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new DOMException('denied', 'SecurityError')
    })
    history.replaceState(null, '', `/#ticket=${MOCK_TICKET}`)
    expect(await bootstrap()).toBe('ok')
    await expect(get('/local/v1/status')).resolves.toMatchObject({ state: 'online' })
    expect(calls.at(-1)!.headers.authorization).toMatch(/^Bearer [0-9a-f]{64}$/)
    vi.restoreAllMocks()
  })

  it('gives up on a link after a few seconds without an answer', async () => {
    vi.useFakeTimers()
    agent.hanging = true
    history.replaceState(null, '', `/#ticket=${MOCK_TICKET}`)
    const access = bootstrap()
    await vi.advanceTimersByTimeAsync(TIMEOUT_MS)
    expect(await access).toBe('no_answer')
  })

  it('does not call a link used when the agent refused it for another reason', async () => {
    agent.hosts = ['127.0.0.1:47844']
    history.replaceState(null, '', `/#ticket=${MOCK_TICKET}`)
    expect(await bootstrap()).toBe('no_answer')
    expect(calls.at(-1)?.path).toBe('/local/v1/session')
    agent.hosts = []
    expect(await retryLink()).toBe('ok')
  })

  it('keeps a reloaded tab working with its stored token', async () => {
    sessionStorage.setItem('overlobby.token', MOCK_TOKEN)
    history.replaceState(null, '', `/#ticket=${'0'.repeat(64)}`)
    expect(await bootstrap()).toBe('ok')
  })

  it('ignores anything else in the fragment', async () => {
    history.replaceState(null, '', `/#token=${MOCK_TOKEN}`)
    expect(await bootstrap()).toBe('no_link')
    expect(sessionStorage.getItem('overlobby.token')).toBeNull()
    expect(calls).toEqual([])
  })

  it('sends the token only in the Authorization header', async () => {
    sessionStorage.setItem('overlobby.token', MOCK_TOKEN)
    await bootstrap()
    await get('/local/v1/status')
    const c = calls.at(-1)!
    expect(c.headers.authorization).toBe(`Bearer ${MOCK_TOKEN}`)
    expect(c.path).not.toContain(MOCK_TOKEN)
  })

  it('forgets a token the agent refuses', async () => {
    sessionStorage.setItem('overlobby.token', 'b'.repeat(64))
    await bootstrap()
    await expect(get('/local/v1/status')).rejects.toMatchObject({ status: 401, code: 'unauthorized' })
    expect(sessionStorage.getItem('overlobby.token')).toBeNull()
    expect(getAccess()).toBe('expired')
  })

  it('takes a new link opened in the same tab, where nothing reloads', async () => {
    sessionStorage.setItem('overlobby.token', 'b'.repeat(64))
    await bootstrap()
    await expect(get('/local/v1/status')).rejects.toMatchObject({ status: 401 })
    expect(getAccess()).toBe('expired')
    window.location.hash = `#ticket=${MOCK_TICKET}`
    window.dispatchEvent(new HashChangeEvent('hashchange'))
    await expect.poll(getAccess).toBe('ok')
    expect(window.location.hash).toBe('')
    traded()
  })

  it('tells of a new token before the page shows it is in', async () => {
    const seen: string[] = []
    onNewToken(() => seen.push(getAccess()))
    history.replaceState(null, '', `/#ticket=${MOCK_TICKET}`)
    await bootstrap()
    expect(seen).toEqual(['loading'])
  })

  it('forgets only the token that was refused, not one traded since', async () => {
    sessionStorage.setItem('overlobby.token', MOCK_TOKEN)
    await bootstrap()
    // A new link is traded while a call with the old token waits for its 401.
    vi.stubGlobal('fetch', async () => {
      sessionStorage.setItem('overlobby.token', 'c'.repeat(64))
      return new Response(JSON.stringify({ error: { code: 'unauthorized', message: 'x' } }), { status: 401 })
    })
    await expect(get('/local/v1/status')).rejects.toMatchObject({ status: 401 })
    expect(sessionStorage.getItem('overlobby.token')).toBe('c'.repeat(64))
    expect(getAccess()).toBe('ok')
  })

  it('reports a call that gets no answer in time as `timeout`, and a core that doesn’t answer as `stopping`', async () => {
    sessionStorage.setItem('overlobby.token', MOCK_TOKEN)
    await bootstrap()
    agent.hanging = true
    const late = await get('/local/v1/status', undefined, 20).catch((x: unknown) => x)
    expect(late).toMatchObject({ code: 'timeout' })
    expect(isBusy(late)).toBe(true)
    agent.hanging = false
    agent.busy = true
    const busy = await get('/local/v1/status').catch((x: unknown) => x)
    expect(busy).toMatchObject({ status: 503, code: 'stopping' })
    expect(isBusy(busy)).toBe(true)
    expect(getAccess()).toBe('ok')
  })

  it('asks the Windows app for a link, and nothing in a browser', () => {
    expect(askAppForLink()).toBe(false)
    const postMessage = vi.fn()
    window.ipc = { postMessage }
    expect(askAppForLink()).toBe(true)
    expect(postMessage).toHaveBeenCalledWith('expired')
    delete window.ipc
    expect(ASK_AGAIN_MS).toBeGreaterThanOrEqual(10_000)
  })

  it('reports a stopped agent as `stopped`', async () => {
    sessionStorage.setItem('overlobby.token', MOCK_TOKEN)
    await bootstrap()
    const { agent } = await import('../test/mock-fetch.ts')
    agent.stopped = true
    const e = await get('/local/v1/status').catch((x: unknown) => x)
    expect(e).toBeInstanceOf(LocalApiError)
    expect((e as LocalApiError).code).toBe('stopped')
  })
})
