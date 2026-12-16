// A stand-in for the agent's local API (crates/agent/src/local/server.rs),
// for development and tests only. Same paths, documents, error codes and
// statuses, and the same token, Host, Origin, ticket and body rules, so the
// app meets them early.
//
// Test controls (never in the real agent), under /__mock/:
//   POST /__mock/scenario {"scenario": "..."}   switch the example data
//   POST /__mock/update {"ready": "0.5.0"}       what the status says about updates
//   POST /__mock/stop | /__mock/start            pretend Overlobby stopped (start also ends busy and hang)
//   POST /__mock/busy                            Overlobby runs, but its core doesn't answer: 503 `stopping`
//   POST /__mock/hang                            requests get no answer at all, until /__mock/start
//   POST /__mock/ticket                          a new one-time ticket: {"ticket": "..."}
//   POST /__mock/expire {"token"?: "..."}        that token, or every one, stops working
//   POST /__mock/claim {"state": "approved" | "failed", "code"?}  finish setup

import type { Boost, Claim, LocationChoice, ProxyVersion, Server, Update } from '../src/api/types.ts'
import * as fx from './fixtures.ts'

/** A session the mock knows from the start, as if a page had traded a link before. */
export const MOCK_TOKEN = 'a'.repeat(64)
/** A ticket a new mock takes once, like the link `overlobby open` prints. More from `POST /__mock/ticket`. */
export const MOCK_TICKET = 'f'.repeat(64)

/** The agent reads at most this much of a body (MAX_BODY). */
const MAX_BODY = 16 * 1024
/** Bug reports: at most this many UTF-16 units, after trimming. */
const MAX_MESSAGE = 2000

export interface MockRequest {
  method: string
  path: string
  headers: Record<string, string | undefined>
  body: string
}

export interface MockResponse {
  status: number
  body: unknown
  /** The request never got an answer (Overlobby stopped). */
  dropped?: boolean
  /** The request gets no answer, and stays open. */
  hang?: boolean
}

type Json = Record<string, unknown>

/** What each path of the API answers to, as in `api` in server.rs. */
const ROUTES: Record<string, 'GET' | 'POST'> = {
  '/local/v1/status': 'GET',
  '/local/v1/servers': 'GET',
  '/local/v1/connections': 'GET',
  '/local/v1/games': 'GET',
  '/local/v1/events': 'GET',
  '/local/v1/doctor': 'GET',
  '/local/v1/website': 'GET',
  '/local/v1/servers/players': 'GET',
  '/local/v1/servers/port': 'POST',
  '/local/v1/servers/proxy-protocol': 'POST',
  '/local/v1/boost': 'POST',
  '/local/v1/update': 'POST',
  '/local/v1/locations': 'POST',
  '/local/v1/bug-report': 'POST',
  '/local/v1/claim/cancel': 'POST',
}

const hex64 = () => Array.from(crypto.getRandomValues(new Uint8Array(32)), (b) => b.toString(16).padStart(2, '0')).join('')

const err = (status: number, code: string, message = code): MockResponse => ({ status, body: { error: { code, message } } })
const ok = (body: unknown, status = 200): MockResponse => ({ status, body })
const STOPPING = err(503, 'stopping', 'Overlobby is stopping.')

export class MockAgent {
  scenario: fx.Scenario = 'online'
  stopped = false
  /** Running, but the core doesn't answer: what needs it gets 503 `stopping`. */
  busy = false
  /** Nothing answers, and nothing closes. */
  hanging = false
  claim: Claim = { ...fx.IDLE_CLAIM }
  /** Ports set in the app, by server id, and by server id and profile for an extra port. */
  ports = new Map<string, number>()
  /** Boost routing, once switched in the app. */
  boost: boolean | null = null
  /** The location boost uses; null: left to us. */
  boostLocation: number | null = null
  /** Updates, where a test or the app changed them. */
  update: Partial<Update> = {}
  /** PROXY protocol set in the app, by server id and protocol. */
  proxies = new Map<string, ProxyVersion>()
  /** Locations chosen in the app. */
  locations: LocationChoice | null = null
  /** Approve setup by itself after this many claim polls (dev mode); 0: never. */
  autoApproveAfter = 0
  /** The settings file can't be changed, as in a container. */
  readOnly = false
  /** Our website answers, so with no location in reach the network blocks us. */
  website = true
  private polls = 0
  /** Allowed Host values; empty: any (unit tests run without one). */
  hosts: string[] = []
  /** The port the page is served on, which no game may use. */
  ownPort = 47844
  /** Tickets not traded yet. Each works once. */
  readonly tickets = new Set<string>([MOCK_TICKET])
  /** Session tokens that work. */
  readonly sessions = new Set<string>([MOCK_TOKEN])

  constructor(scenario: fx.Scenario = 'online') {
    this.scenario = scenario
  }

  /** A new one-time ticket, as `overlobby open` makes. */
  newTicket(): string {
    const t = hex64()
    this.tickets.add(t)
    return t
  }

  handle(req: MockRequest): MockResponse {
    const url = new URL(req.path, 'http://mock')
    const path = url.pathname

    if (path.startsWith('/__mock/')) return this.control(path, req.body)
    if (this.stopped) return { status: 0, body: null, dropped: true }
    if (this.hanging) return { status: 0, body: null, hang: true }
    // The agent's gate (crates/agent/src/local/server.rs, `gate`), in its order.
    if (this.hosts.length && !this.hosts.includes(req.headers.host ?? '')) return err(421, 'wrong_host')
    if (req.method === 'OPTIONS') return err(405, 'method_not_allowed')
    const origin = req.headers.origin
    // Without hosts (unit tests) any origin is this page's.
    if (origin !== undefined && this.hosts.length && !this.hosts.some((h) => origin.toLowerCase() === `http://${h}`)) return err(403, 'cross_origin')
    const site = req.headers['sec-fetch-site']
    if (site !== undefined && site !== 'same-origin' && site !== 'none') return err(403, 'cross_origin')
    const method = req.method === 'HEAD' ? 'GET' : req.method
    if (method !== 'GET') {
      if (origin === undefined) return err(403, 'origin_required')
      if (!(req.headers['content-type'] ?? '').toLowerCase().startsWith('application/json')) return err(415, 'json_required')
    }
    if (path === '/local/v1/session' && method === 'POST') {
      const v = readJson(req.body)
      if ('status' in v) return v
      const ticket = typeof v.json.ticket === 'string' ? v.json.ticket : ''
      if (!this.tickets.delete(ticket)) return err(401, 'ticket_used')
      const token = hex64()
      this.sessions.add(token)
      return ok({ token })
    }
    const bearer = req.headers.authorization?.startsWith('Bearer ') ? req.headers.authorization.slice(7).trim() : ''
    if (!this.sessions.has(bearer)) return err(401, 'unauthorized')

    const wanted = path === '/local/v1/claim' ? (method === 'GET' || method === 'POST' ? method : undefined) : ROUTES[path]
    if (path !== '/local/v1/claim' && wanted === undefined) return err(404, 'not_found')
    if (wanted !== method) return err(405, 'method_not_allowed')
    if (method === 'GET') return this.read(path, url.searchParams)
    const v = readJson(req.body)
    if ('status' in v) return v
    return this.change(path, v.json)
  }

  private read(path: string, q: URLSearchParams): MockResponse {
    const s = this.scenario
    switch (path) {
      case '/local/v1/status': {
        if (this.busy) return STOPPING
        const st = { ...fx.status(s), ...(this.boost === null ? {} : { boost: this.boosted() }) }
        if (st.boost) st.boost = { ...st.boost, chosen: this.boostLocation }
        st.update = { ...st.update, ...this.update }
        if (this.claim.state === 'approved') return ok({ ...fx.status('online'), state: 'connecting' })
        return ok(st)
      }
      case '/local/v1/servers':
        return this.busy ? STOPPING : ok({ servers: this.servers() })
      case '/local/v1/servers/players': {
        if (this.busy) return STOPPING
        const visits = fx.visits(s, q.get('id') ?? '')
        const limit = Number(q.get('limit') ?? 50)
        return ok({ days: 7, total: visits.length, visits: visits.slice(0, Number.isInteger(limit) && limit >= 0 ? limit : 50) })
      }
      case '/local/v1/connections':
        return this.busy ? STOPPING : ok(fx.connections(s, this.locations))
      case '/local/v1/games':
        return ok(fx.games(s))
      case '/local/v1/events': {
        const events = fx.events(s)
        const after = Number(q.get('after') ?? 0) || 0
        const limit = Math.min(Number(q.get('limit') ?? 200) || 200, 200)
        return ok({ events: events.filter((e) => e.seq > after).slice(0, limit), last_seq: events.at(-1)?.seq ?? 0 })
      }
      case '/local/v1/doctor':
        return ok({ ran_at_unix_ms: Date.now(), checks: fx.checks(s) })
      case '/local/v1/website':
        return ok({ reachable: this.website })
      case '/local/v1/claim':
        if (this.claim.state === 'starting') {
          // The agent has asked our website for a code by the next poll.
          this.polls = 0
          this.claim = fx.waitingClaim()
        } else if (this.claim.state === 'waiting' && this.autoApproveAfter > 0 && ++this.polls >= this.autoApproveAfter) {
          this.claim = { ...this.claim, state: 'approved', code: null, account: 'sam@example.com', expires_in_s: null }
        }
        return ok(this.claim)
      default:
        return err(404, 'not_found')
    }
  }

  private change(path: string, v: Json): MockResponse {
    const s = this.scenario
    switch (path) {
      case '/local/v1/servers/port': {
        if (this.busy) return STOPPING
        const server = this.servers().find((x) => typeof v.id === 'string' && x.id === v.id)
        if (!server) return err(404, 'unknown_server')
        if (v.extra !== undefined && !server.extras.some((e) => e.profile === v.extra)) return err(404, 'unknown_extra')
        const port = typeof v.port === 'number' && Number.isInteger(v.port) && v.port > 0 && v.port <= 65535 ? v.port : 0
        const count = v.extra ? 1 : Math.max(1, ...server.ports.map((p) => p.count))
        const last = port + count - 1
        if (port === 0 || last > 65535) return err(422, 'bad_port', 'Choose a port between 1 and 65535.')
        if (this.ownPort >= port && this.ownPort <= last) return err(422, 'own_port', 'Overlobby itself uses this port.')
        if (this.readOnly) return err(409, 'save_failed')
        if (v.extra) {
          this.ports.set(`${server.id} ${String(v.extra)}`, port)
          return ok({ id: server.id, extra: v.extra, port })
        }
        this.ports.set(server.id, port)
        return ok({ id: server.id, local_target: `127.0.0.1:${port}` })
      }
      case '/local/v1/servers/proxy-protocol': {
        if (this.busy) return STOPPING
        const server = this.servers().find((x) => typeof v.id === 'string' && x.id === v.id)
        if (!server) return err(404, 'unknown_server')
        const protocol = (['tcp', 'udp'] as const).find((p) => p in v && server.ports.some((x) => x.protocol === p))
        const version = protocol ? v[protocol] : undefined
        const valid = version === 'off' || version === 'v2' || (version === 'v1' && protocol === 'tcp')
        if (!protocol || !valid) return err(422, 'bad_proxy_protocol')
        if (this.readOnly) return err(409, 'save_failed')
        this.proxies.set(`${server.id} ${protocol}`, version)
        return ok({ id: server.id, proxy_protocol: { [protocol]: version } })
      }
      case '/local/v1/boost':
        if (!fx.status(s).boost) return err(404, 'no_boost')
        if (typeof v.on !== 'boolean' && typeof v.location !== 'number' && v.location !== null) return err(422, 'bad_request')
        if (typeof v.location === 'number' && !fx.status(s).boost?.places.some((p) => p.id === v.location)) return err(404, 'unknown_location')
        if (this.readOnly) return err(409, 'save_failed')
        if (v.location !== undefined) this.boostLocation = v.location as number | null
        if (typeof v.on === 'boolean') this.boost = v.on
        return ok(this.boost === null ? { ...fx.status(s).boost!, chosen: this.boostLocation } : this.boosted())
      case '/local/v1/update': {
        const auto = typeof v.auto === 'boolean' ? v.auto : undefined
        const check = v.check === true
        if (auto === undefined && !check && v.install !== true) return err(422, 'bad_request')
        const now = { ...fx.status(s).update, ...this.update }
        if (!now.can_install || (auto === undefined && !check && !now.ready)) return err(404, 'no_update')
        if (this.readOnly) return err(409, 'save_failed')
        this.update = { ...this.update, ...(auto !== undefined ? { auto } : check ? { checking: true } : { installing: true }) }
        return ok({ ...now, ...this.update })
      }
      case '/local/v1/locations': {
        const id = (k: string): number | null | undefined => {
          const x = v[k]
          if (x === undefined || x === null) return null
          return typeof x === 'number' && Number.isInteger(x) && x >= 0 && x <= 65535 ? x : undefined
        }
        const [primary, backup] = [id('primary'), id('backup')]
        let to: LocationChoice
        if (v.automatic === true) to = { automatic: true, primary: null, backup: null }
        else if (v.automatic === false && typeof primary === 'number' && backup !== undefined) to = { automatic: false, primary, backup }
        else return err(422, 'bad_request')
        if (this.busy) return STOPPING
        const known = (n: number | null) => fx.connections(s).locations.some((l) => l.id === n)
        if (!to.automatic && (!known(to.primary) || (to.backup !== null && !known(to.backup)))) return err(404, 'unknown_location')
        if (!to.automatic && to.primary === to.backup) return err(422, 'same_place')
        if (this.readOnly) return err(409, 'save_failed')
        this.locations = to
        return ok(to)
      }
      case '/local/v1/bug-report': {
        const message = typeof v.message === 'string' ? v.message.trim() : ''
        if (!message || message.length > MAX_MESSAGE) return err(422, 'bad_message')
        if (s === 'offline') return err(502, 'no_internet')
        return ok({ id: 482139 }, 201)
      }
      case '/local/v1/claim':
        if (fx.status(s).setup.done) return err(409, 'already_set_up', 'This PC is already set up.')
        // As the agent: one already under way is the answer; otherwise it starts without a code.
        if (this.claim.state !== 'starting' && this.claim.state !== 'waiting') this.claim = { ...fx.IDLE_CLAIM, state: 'starting' }
        return ok(this.claim, 202)
      case '/local/v1/claim/cancel':
        if (this.claim.state === 'starting' || this.claim.state === 'waiting') this.claim = { ...fx.IDLE_CLAIM, state: 'cancelled' }
        return ok(this.claim)
      default:
        return err(404, 'not_found')
    }
  }

  /** A server with a new port answers on it. */
  private servers() {
    return fx.servers(this.scenario).map((s): Server => {
      const port = this.ports.get(s.id)
      const extras = s.extras.map((e) => {
        const own = this.ports.get(`${s.id} ${e.profile}`)
        return own ? { ...e, local_target: `127.0.0.1:${own}` } : e
      })
      const x = { ...s, extras, ports: s.ports.map((p) => ({ ...p, proxy_protocol: this.proxies.get(`${s.id} ${p.protocol}`) ?? p.proxy_protocol })) }
      return port ? { ...x, local_target: `127.0.0.1:${port}`, ...(x.problem === 'not_connected' ? {} : { state: 'ready', problem: null, server_running: true }) } : x
    })
  }

  private boosted(): Boost {
    return { on: this.boost === true, state: this.boost ? 'on' : 'off', error: null, chosen: this.boostLocation, location: null, saved_ms: null, way: null, places: this.boost ? (fx.status('online').boost?.places ?? []) : [] }
  }

  private control(path: string, body: string): MockResponse {
    const b = JSON.parse(body || '{}') as { scenario?: fx.Scenario; state?: string; code?: string; token?: string }
    switch (path) {
      case '/__mock/scenario':
        if (!b.scenario || !fx.SCENARIOS.includes(b.scenario)) return { status: 400, body: { error: 'unknown scenario' } }
        this.scenario = b.scenario
        this.claim = { ...fx.IDLE_CLAIM }
        this.ports.clear()
        this.boost = null
        this.boostLocation = null
        this.update = {}
        this.proxies.clear()
        this.locations = null
        return { status: 204, body: null }
      case '/__mock/update':
        this.update = JSON.parse(body) as Partial<Update>
        return { status: 204, body: null }
      case '/__mock/stop':
        this.stopped = true
        return { status: 204, body: null }
      case '/__mock/start':
        this.stopped = false
        this.busy = false
        this.hanging = false
        return { status: 204, body: null }
      case '/__mock/busy':
        this.busy = true
        return { status: 204, body: null }
      case '/__mock/hang':
        this.hanging = true
        return { status: 204, body: null }
      case '/__mock/ticket':
        return ok({ ticket: this.newTicket() })
      case '/__mock/expire':
        if (b.token) this.sessions.delete(b.token)
        else this.sessions.clear()
        return { status: 204, body: null }
      case '/__mock/claim':
        if (b.state === 'approved') {
          this.claim = { ...this.claim, state: 'approved', code: null, account: 'sam@example.com', expires_in_s: null }
        } else if (b.state === 'failed') {
          this.claim = { ...this.claim, state: 'failed', code: null, error: { code: b.code ?? 'expired', detail: 'the code expired before it was approved' } }
        }
        return { status: 204, body: null }
      default:
        return { status: 404, body: null }
    }
  }
}

/** As the agent's `read_json`: at most 16 KiB, empty is `{}`, and a JSON object or 400. */
function readJson(body: string): { json: Json } | MockResponse {
  if (new TextEncoder().encode(body).length > MAX_BODY) return err(413, 'too_large')
  if (!body) return { json: {} }
  try {
    const v: unknown = JSON.parse(body)
    // The agent reads fields of any JSON value; anything else has none.
    return { json: typeof v === 'object' && v !== null && !Array.isArray(v) ? (v as Json) : {} }
  } catch {
    return err(400, 'bad_json')
  }
}
