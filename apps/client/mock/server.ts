// The mock local server: serves the built app (dist/) and the mock API
// with the same security headers as the agent. For development and the
// browser tests only.
//
//   node mock/server.ts [--port 47990] [--scenario online] [--dev]
//
// --dev approves a started setup by itself after a few seconds.

import { createServer } from 'node:http'
import { readFile } from 'node:fs/promises'
import { extname, join, normalize, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import { MOCK_TICKET, MockAgent } from './api.ts'
import { SCENARIOS, type Scenario } from './fixtures.ts'

/** Same policy as crates/agent/src/local/server.rs (a unit test compares them). */
export const CSP =
  "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; " +
  "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

const SECURITY_HEADERS: Record<string, string> = {
  'content-security-policy': CSP,
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
  'referrer-policy': 'no-referrer',
  'cross-origin-opener-policy': 'same-origin',
  'cross-origin-resource-policy': 'same-origin',
  'permissions-policy': 'camera=(), microphone=(), geolocation=(), usb=(), payment=()',
}

const TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.json': 'application/json',
  '.png': 'image/png',
}

export function startMockServer(opts: { port: number; dist: string; scenario?: Scenario; dev?: boolean }) {
  const agent = new MockAgent(opts.scenario ?? 'online')
  agent.hosts = [`127.0.0.1:${opts.port}`, `localhost:${opts.port}`]
  agent.ownPort = opts.port
  if (opts.dev) agent.autoApproveAfter = 4
  const dist = resolve(opts.dist)

  const server = createServer(async (req, res) => {
    const chunks: Buffer[] = []
    for await (const c of req) chunks.push(c as Buffer)
    const path = req.url ?? '/'
    const send = (status: number, body: string | Buffer, type: string, extra: Record<string, string> = {}) => {
      res.writeHead(status, { ...SECURITY_HEADERS, 'cache-control': 'no-store', 'content-type': type, ...extra })
      res.end(body)
    }
    if (path.startsWith('/local/') || path.startsWith('/__mock/')) {
      const headers: Record<string, string | undefined> = {}
      for (const [k, v] of Object.entries(req.headers)) headers[k] = Array.isArray(v) ? v.join(',') : v
      const r = agent.handle({ method: req.method ?? 'GET', path, headers, body: Buffer.concat(chunks).toString('utf8') })
      if (r.dropped) {
        req.socket.destroy()
        return
      }
      // No answer: the page gives up by itself.
      if (r.hang) return
      if (r.status === 204) {
        res.writeHead(204, SECURITY_HEADERS)
        res.end()
        return
      }
      send(r.status, JSON.stringify(r.body), 'application/json')
      return
    }
    if (agent.hosts.length && !agent.hosts.includes(req.headers.host ?? '')) {
      send(421, 'wrong host', 'text/plain')
      return
    }
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      send(405, 'not allowed', 'text/plain')
      return
    }
    const pathname = new URL(path, 'http://x').pathname
    const ext = extname(pathname)
    const file = ext ? normalize(join(dist, pathname)) : join(dist, 'index.html')
    if (!file.startsWith(dist)) {
      send(404, 'not found', 'text/plain')
      return
    }
    try {
      const body = await readFile(file)
      send(200, body, TYPES[extname(file)] ?? 'application/octet-stream')
    } catch {
      send(404, 'not found', 'text/plain')
    }
  })
  server.listen(opts.port, '127.0.0.1')
  return { server, agent }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const { values } = parseArgs({
    options: {
      port: { type: 'string', default: '47990' },
      dist: { type: 'string', default: resolve(import.meta.dirname, '../dist') },
      scenario: { type: 'string', default: 'online' },
      dev: { type: 'boolean', default: false },
    },
  })
  const scenario = values.scenario as Scenario
  if (!SCENARIOS.includes(scenario)) throw new Error(`unknown scenario ${scenario}; one of ${SCENARIOS.join(', ')}`)
  const port = Number(values.port)
  startMockServer({ port, dist: values.dist, scenario, dev: values.dev })
  console.log(`mock overlobby app: http://127.0.0.1:${port}/#ticket=${MOCK_TICKET}`)
  console.log(`  the link works once; another: curl -XPOST 127.0.0.1:${port}/__mock/ticket`)
}
