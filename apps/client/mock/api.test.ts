import { describe, expect, it } from 'vitest'
import { MOCK_TICKET, MOCK_TOKEN, MockAgent, type MockResponse } from './api.ts'

// The mock keeps the agent's rules (crates/agent/src/local/server.rs), so the
// app meets them in development and tests.

const auth = { authorization: `Bearer ${MOCK_TOKEN}` }
const page = { origin: 'http://127.0.0.1:47844', 'content-type': 'application/json' }

function call(a: MockAgent, method: string, path: string, body?: unknown, headers: Record<string, string> = auth): MockResponse {
  return a.handle({ method, path, headers: method === 'GET' ? headers : { ...page, ...headers }, body: typeof body === 'string' ? body : body === undefined ? '' : JSON.stringify(body) })
}
const code = (r: MockResponse) => [r.status, (r.body as { error?: { code: string } } | null)?.error?.code]

describe('mock agent', () => {
  it('takes a ticket once, and gives a new token for it', () => {
    const a = new MockAgent()
    const r = call(a, 'POST', '/local/v1/session', { ticket: MOCK_TICKET }, {})
    const token = (r.body as { token: string }).token
    expect(token).toMatch(/^[0-9a-f]{64}$/)
    expect(code(call(a, 'POST', '/local/v1/session', { ticket: MOCK_TICKET }, {}))).toEqual([401, 'ticket_used'])
    expect(call(a, 'GET', '/local/v1/status', undefined, { authorization: `Bearer ${token}` }).status).toBe(200)
    const fresh = (call(a, 'POST', '/__mock/ticket').body as { ticket: string }).ticket
    expect(call(a, 'POST', '/local/v1/session', { ticket: fresh }, {}).status).toBe(200)
  })

  it('ends a session, or all of them', () => {
    const a = new MockAgent()
    call(a, 'POST', '/__mock/expire', { token: MOCK_TOKEN })
    expect(code(call(a, 'GET', '/local/v1/status'))).toEqual([401, 'unauthorized'])
  })

  it('answers 503 `stopping` while busy, for what needs the agent’s core', () => {
    const a = new MockAgent()
    a.busy = true
    expect(code(call(a, 'GET', '/local/v1/status'))).toEqual([503, 'stopping'])
    expect(code(call(a, 'POST', '/local/v1/servers/port', { id: '1042', port: 25566 }))).toEqual([503, 'stopping'])
    expect(call(a, 'GET', '/local/v1/events').status).toBe(200)
  })

  it('reads bodies as the agent does', () => {
    const a = new MockAgent()
    expect(code(call(a, 'POST', '/local/v1/boost', '{nope'))).toEqual([400, 'bad_json'])
    expect(code(call(a, 'POST', '/local/v1/bug-report', { message: 'x'.repeat(17 * 1024) }))).toEqual([413, 'too_large'])
    expect(code(call(a, 'POST', '/local/v1/boost', ''))).toEqual([422, 'bad_request'])
    expect(code(call(a, 'GET', '/local/v1/boost'))).toEqual([405, 'method_not_allowed'])
    expect(code(call(a, 'POST', '/local/v1/status', {}))).toEqual([405, 'method_not_allowed'])
    expect(code(call(a, 'GET', '/local/v1/nothing'))).toEqual([404, 'not_found'])
  })

  it('checks ports, updates, locations and bug reports with the agent’s codes', () => {
    const a = new MockAgent()
    expect(code(call(a, 'POST', '/local/v1/servers/port', { id: '9', port: 25566 }))).toEqual([404, 'unknown_server'])
    for (const port of [0, 65536, 1.5, '25566']) expect(code(call(a, 'POST', '/local/v1/servers/port', { id: '1042', port }))).toEqual([422, 'bad_port'])
    expect(code(call(a, 'POST', '/local/v1/servers/port', { id: '1042', port: 47844 }))).toEqual([422, 'own_port'])
    expect(code(call(a, 'POST', '/local/v1/update', {}))).toEqual([422, 'bad_request'])
    expect(code(call(a, 'POST', '/local/v1/update', { install: true }))).toEqual([404, 'no_update'])
    expect(code(call(a, 'POST', '/local/v1/locations', { automatic: false }))).toEqual([422, 'bad_request'])
    expect(code(call(a, 'POST', '/local/v1/locations', { automatic: false, primary: 99 }))).toEqual([404, 'unknown_location'])
    expect(call(a, 'POST', '/local/v1/locations', { automatic: true, primary: 1 }).body).toEqual({ automatic: true, primary: null, backup: null })
    expect(call(a, 'POST', '/local/v1/locations', { automatic: false, primary: 1 }).body).toEqual({ automatic: false, primary: 1, backup: null })
    expect(code(call(a, 'POST', '/local/v1/bug-report', { message: `  ${'x'.repeat(2000)}  ` })).at(0)).toBe(201)
    expect(code(call(a, 'POST', '/local/v1/bug-report', { message: '   ' }))).toEqual([422, 'bad_message'])
  })

  it('starts setup without a code, which the next poll has', () => {
    const a = new MockAgent('not_set_up')
    const started = call(a, 'POST', '/local/v1/claim', {})
    expect(started.status).toBe(202)
    expect(started.body).toMatchObject({ state: 'starting', code: null })
    expect(call(a, 'GET', '/local/v1/claim').body).toMatchObject({ state: 'waiting', code: 'WDJB-MJHT' })
  })
})
