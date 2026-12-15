import { createCipheriv, createHash, createHmac, createPublicKey, diffieHellman, generateKeyPairSync } from 'node:crypto'
import { spawn, spawnSync, type ChildProcess } from 'node:child_process'
import { createSocket } from 'node:dgram'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import { createServer as createTcpServer } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { Page } from '@playwright/test'
import { expect, expectNoAxeViolations, shot, test } from './fixtures.ts'
import { FAKE_POP, OVERLOBBY } from './agent-paths.ts'

// End to end with the real Overlobby binary: it runs without admin rights
// against the fake PoP from crates/agent's tests, serves
// the app embedded at build time, and a real browser opens it through
// `overlobby open`. A tiny stand-in for the website's claim API lets the setup
// run all the way through. Build first: `pnpm test:agent` does.

const CLAIM_CODE = 'E2E-CODE'
const ACCOUNT = 'e2e-host@example.test'

let dir = ''
let agent: ChildProcess | null = null
let pop: ChildProcess | null = null
let api: Server | null = null
let apiPort = 0
let uiPort = 0
let approved = false
let agentLog = ''

const tcpPort = () =>
  new Promise<number>((res) => {
    const s = createTcpServer().listen(0, '127.0.0.1', () => {
      const p = (s.address() as { port: number }).port
      s.close(() => res(p))
    })
  })

const udpPort = () =>
  new Promise<number>((res) => {
    const s = createSocket('udp4').bind(0, '127.0.0.1', () => {
      const p = s.address().port
      s.close(() => res(p))
    })
  })

const args = () => ['--config', join(dir, 'agent.toml'), '--state-dir', join(dir, 'state'), '--runtime-dir', join(dir, 'run')]

async function until(what: string, ok: () => boolean, ms = 15_000) {
  const end = Date.now() + ms
  while (!ok()) {
    if (Date.now() > end) throw new Error(`timed out waiting for ${what}\n--- agent log ---\n${agentLog}`)
    await new Promise((r) => setTimeout(r, 100))
  }
}

async function startAgent(popPort: number) {
  agent = spawn(OVERLOBBY, ['run', '--edge', `127.0.0.1:${popPort}`, '--pop-key', join(dir, 'pop.pub'), ...args()], {
    stdio: ['ignore', 'ignore', 'pipe'],
  })
  agent.stderr!.on('data', (d: Buffer) => (agentLog += d.toString()))
  // The agent gives out links once its page is served.
  await until('the app page', () => spawnSync(OVERLOBBY, ['open', '--no-browser', ...args()]).status === 0)
}

/** The fake PoP knows every agent, so it starts only once this one is approved. */
async function startPop() {
  pop = spawn(
    FAKE_POP,
    [
      'serve',
      '--listen',
      `127.0.0.1:${popPort}`,
      '--key',
      join(dir, 'pop.key'),
      '--pop-id',
      '1',
      '--pool',
      '198.51.100.7',
      '--endpoint',
      '1:tcp:25565:1:40001:minecraft-java:cozy-otter:example.test',
      '--endpoint',
      '2:udp:30001',
    ],
    { stdio: ['pipe', 'pipe', 'inherit'] },
  )
  let popOut = ''
  pop.stdout!.on('data', (d: Buffer) => (popOut += d.toString()))
  await until('the fake PoP', () => popOut.includes('ready'))
}

async function stopAgent() {
  if (!agent) return
  const a = agent
  agent = null
  const exited = new Promise((r) => a.once('exit', r))
  a.kill('SIGTERM')
  await exited
}

/** A screenshot at desktop and phone width. */
async function shotBoth(page: Page, name: string) {
  for (const width of [1280, 390]) {
    await page.setViewportSize({ width, height: 800 })
    await shot(page, name)
  }
  await page.setViewportSize({ width: 1280, height: 800 })
}

/** An IPv4/UDP packet as the PoP hands it to the agent (UDP checksum 0: none). */
function udpPacket(src: string, sport: number, dst: string, dport: number, payload: Buffer): string {
  const ip = (a: string) => a.split('.').map(Number)
  const len = 28 + payload.length
  const h = Buffer.from([0x45, 0, len >> 8, len & 0xff, 0, 1, 0x40, 0, 64, 17, 0, 0, ...ip(src), ...ip(dst)])
  let sum = 0
  for (let i = 0; i < 20; i += 2) sum += h.readUInt16BE(i)
  while (sum > 0xffff) sum = (sum & 0xffff) + (sum >> 16)
  h.writeUInt16BE(~sum & 0xffff, 10)
  const u = Buffer.alloc(8)
  u.writeUInt16BE(sport, 0)
  u.writeUInt16BE(dport, 2)
  u.writeUInt16BE(8 + payload.length, 4)
  return Buffer.concat([h, u, payload]).toString('hex')
}

/** The pairing code as the website sends it: only this agent can read it (crates/proto/src/sealed.rs). */
function seal(agentKey: string, code: string): string {
  const to = Buffer.from(agentKey, 'base64')
  const spki = Buffer.from('302a300506032b656e032100', 'hex')
  const { privateKey, publicKey } = generateKeyPairSync('x25519')
  const e = publicKey.export({ format: 'der', type: 'spki' }).subarray(spki.length)
  const secret = diffieHellman({ privateKey, publicKey: createPublicKey({ key: Buffer.concat([spki, to]), format: 'der', type: 'spki' }) })
  const hash = (...b: Buffer[]) => createHash('blake2s256').update(Buffer.concat(b)).digest()
  const mac = (k: Buffer, ...b: Buffer[]) => createHmac('blake2s256', k).update(Buffer.concat(b)).digest()
  const name = Buffer.from('Noise_N_25519_ChaChaPoly_BLAKE2s')
  const temp = mac(name, secret)
  const cipher = createCipheriv('chacha20-poly1305', mac(temp, mac(temp, Buffer.from([1])), Buffer.from([2])), Buffer.alloc(12), { authTagLength: 16 })
  cipher.setAAD(hash(hash(hash(name, Buffer.from('overlobby pairing code v1')), to), e), { plaintextLength: code.length })
  return Buffer.concat([e, cipher.update(code), cipher.final(), cipher.getAuthTag()]).toString('base64')
}

/** `overlobby open --no-browser`: the link it prints. */
function openLink(): string {
  const r = spawnSync(OVERLOBBY, ['open', '--no-browser', ...args()], { encoding: 'utf8' })
  expect(r.status, r.stderr).toBe(0)
  const m = /(http:\/\/127\.0\.0\.1:\d+\/#ticket=[0-9a-f]{64})/.exec(r.stdout)
  expect(m, r.stdout).toBeTruthy()
  return m![1]!
}

test.describe.configure({ mode: 'serial' })

let popPort = 0

test.beforeAll(async () => {
  for (const b of [OVERLOBBY, FAKE_POP]) {
    if (!existsSync(b)) throw new Error(`${b} is missing: run \`pnpm test:agent\` (it builds overlobby first)`)
  }
  // Short: the agent's Unix socket path must stay under 108 bytes.
  dir = mkdtempSync(join(tmpdir(), 'overlobby-'))

  // The website's claim API, as far as the agent uses it.
  apiPort = await tcpPort()
  api = createServer((req, res) => {
    const json = (status: number, body: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(body))
    }
    if (req.method === 'POST' && req.url === '/agent/v1/claims') {
      let body = ''
      req.on('data', (c: Buffer) => (body += c.toString()))
      req.on('end', () =>
        json(201, {
          claim_id: 'c_e2e',
          poll_secret: 'e2e-poll-secret-never-shown',
          sealed_user_code: seal((JSON.parse(body) as { public_key: string }).public_key, CLAIM_CODE),
          verification_uri: `http://127.0.0.1:${apiPort}/claim`,
          expires_in: 600,
          interval: 1,
        }),
      )
      return
    }
    if (req.method === 'GET' && req.url === '/agent/v1/claims/c_e2e') {
      return json(200, approved ? { status: 'approved', agent_id: 'agt_e2e', account_label: ACCOUNT } : { status: 'pending' })
    }
    res.writeHead(200, { 'content-type': 'text/html' })
    res.end('<!doctype html><title>another site</title><p>Another website.</p>')
  }).listen(apiPort, '127.0.0.1')

  const keys = spawnSync(FAKE_POP, ['keygen'], { encoding: 'utf8' }).stdout.trim().split('\n')
  writeFileSync(join(dir, 'pop.key'), keys[0]!)
  writeFileSync(join(dir, 'pop.pub'), keys[1]!)
  popPort = await udpPort()
  uiPort = await tcpPort()
  writeFileSync(
    join(dir, 'agent.toml'),
    `[api]\nurl = "http://127.0.0.1:${apiPort}"\n\n[local_ui]\nport = ${uiPort}\n\n[[tunnel]]\nid = "2"\nlocal = "127.0.0.1:30001"\n`,
  )
  await startAgent(popPort)
})

test.afterAll(async () => {
  await stopAgent()
  pop?.kill('SIGTERM')
  api?.close()
  if (dir) rmSync(dir, { recursive: true, force: true })
})

test('Overlobby serves its embedded app with real status', async ({ page, browser, consoleLog }) => {
  const link = openLink()
  const urls: string[] = []
  page.on('request', (r) => urls.push(r.url()))
  const resp = await page.goto(link)
  const headers = resp!.headers()
  expect(headers['content-security-policy']).toContain("default-src 'none'")
  expect(headers['x-frame-options']).toBe('DENY')
  expect(Object.keys(headers).filter((h) => h.startsWith('access-control-'))).toEqual([])

  await expect(page.getByRole('heading', { level: 1, name: 'Set up this computer' })).toBeVisible()
  expect(new URL(page.url()).hash).toBe('')
  // Everything loads under the agent's strict CSP, from the binary itself.
  expect(urls.filter((u) => !u.startsWith(`http://127.0.0.1:${uiPort}/`))).toEqual([])
  await expectNoAxeViolations(page, 'real agent: not set up')
  await page.evaluate(() => (document.documentElement.dataset.theme = 'light'))
  await expectNoAxeViolations(page, 'real agent: not set up, light')
  await shotBoth(page, 'agent-not-set-up')

  // The same link a second time: its ticket is spent.
  const again = await browser.newPage()
  await again.goto(link)
  await expect(again.getByRole('heading', { level: 1, name: 'This link was already used' })).toBeVisible()
  await again.close()
  consoleLog.length = 0
})

test('the browser enforces what the agent promises', async ({ page, consoleLog }) => {
  await page.goto(openLink())
  await expect(page.getByRole('heading', { level: 1 })).toBeVisible()
  // No token: refused.
  expect(await page.evaluate(async () => (await fetch('/local/v1/status')).status)).toBe(401)

  // Another website on this computer cannot read the API or start a setup,
  // even if it somehow had the token.
  const token = await page.evaluate(() => sessionStorage.getItem('overlobby.token') ?? '')
  expect(token).toMatch(/^[0-9a-f]{64}$/)
  await page.goto(`http://127.0.0.1:${apiPort}/`)
  const read = await page.evaluate(
    async ([url, t]) => {
      try {
        const r = await fetch(`${url}/local/v1/status`, { headers: { authorization: `Bearer ${t}` } })
        return `read ${r.status}`
      } catch {
        return 'blocked'
      }
    },
    [`http://127.0.0.1:${uiPort}`, token] as const,
  )
  expect(read).toBe('blocked')
  const write = await page.evaluate(async (url) => {
    // A "simple" request needs no preflight; the agent refuses it anyway.
    await fetch(`${url}/local/v1/claim`, { method: 'POST', mode: 'no-cors', body: '{}', headers: { 'content-type': 'text/plain' } }).catch(() => null)
    return 'sent'
  }, `http://127.0.0.1:${uiPort}`)
  expect(write).toBe('sent')
  const claim = await fetch(`http://127.0.0.1:${uiPort}/local/v1/claim`, { headers: { authorization: `Bearer ${token}` } })
  expect(((await claim.json()) as { state: string }).state).toBe('idle')
  // Framing is refused by policy (frame-ancestors 'none' and X-Frame-Options).
  consoleLog.length = 0
})

test('setup runs through the app, then the PC is online', async ({ page, consoleLog }) => {
  await page.goto(openLink())
  await page.getByRole('button', { name: 'Get a pairing code' }).click()
  await expect(page.getByText(CLAIM_CODE)).toBeVisible()
  await expect(page.getByRole('link', { name: 'Open the approval page' })).toHaveAttribute(
    'href',
    `http://127.0.0.1:${apiPort}/claim?code=${CLAIM_CODE}`,
  )
  expect(await page.content()).not.toContain('e2e-poll-secret')
  await expectNoAxeViolations(page, 'real agent: setup code')
  await shotBoth(page, 'agent-setup-code')

  await startPop()
  approved = true
  // The app follows by itself once the website approved.
  await expect(page.getByRole('heading', { level: 1, name: 'Overview' })).toBeVisible()
  expect(existsSync(join(dir, 'state/claim.toml'))).toBe(true)
  await expect(page.locator('.me')).toContainText('Online')
  await page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: 'Games' }).click()
  const mc = page.getByRole('listitem').filter({ has: page.getByRole('heading', { name: 'cozy-otter' }) })
  await expect(mc.locator('code')).toHaveText('cozy-otter.example.test')
  await expect(mc.getByText('Minecraft: Java Edition', { exact: true })).toBeVisible()
  const udp = page.getByRole('listitem').filter({ has: page.getByRole('heading', { name: 'Game 2' }) })
  await expect(udp.locator('code')).toHaveText('198.51.100.7:30001')
  await expectNoAxeViolations(page, 'real agent: servers')
  await shotBoth(page, 'agent-servers')

  await page.getByRole('link', { name: 'Connection' }).click()
  const used = page.getByRole('listitem').filter({ hasText: 'In use' })
  await expect(used).toContainText('edge1')
  // Real readings: every 5 seconds, so the second is the first that can be drawn.
  await expect(used.getByRole('img', { name: /^Ping, last 10 minutes: / })).toBeVisible({ timeout: 20_000 })
  await expect(used.getByRole('img', { name: /^Traffic, last 10 minutes: / })).toBeVisible({ timeout: 20_000 })
  await expect(page.getByText('Checking this computer…')).toHaveCount(0)
  await page.getByRole('region', { name: 'Recent activity' }).getByRole('button', { name: 'Show all' }).click()
  await expect(page.getByText('cozy-otter added.')).toBeVisible()
  await expect(page.getByText(`Setup finished. This computer belongs to ${ACCOUNT}.`)).toBeVisible()
  await expectNoAxeViolations(page, 'real agent: connection')
  await shotBoth(page, 'agent-connection')

  await page.getByRole('link', { name: 'Settings' }).click()
  await expect(page.getByText(ACCOUNT)).toBeVisible()
  await shotBoth(page, 'agent-settings')
  consoleLog.length = 0
})

test('players’ pings come from the PoP’s reports', async ({ page, consoleLog }) => {
  // The game server of tunnel 2, so the player's datagram has somewhere to go.
  const game = createSocket('udp4')
  await new Promise<void>((res) => game.bind(30001, '127.0.0.1', () => res()))
  game.on('message', (m, from) => game.send(m, from.port, from.address))
  try {
    // A player at 203.0.113.50 sends to tunnel 2 through the PoP; then the
    // PoP reports their ping (31.2 ms, joined through edge1, carried by
    // edge1), as overlobby-edge does every 2 s, and a player the agent never
    // saw, whom the app must not show.
    pop!.stdin!.write(`inject valid ${udpPacket('203.0.113.50', 40000, '198.51.100.7', 30001, Buffer.from('hello'))}\n`)
    pop!.stdin!.write(
      'players udp/203.0.113.50:40000/198.51.100.7:30001/1/1/31200/stun_join udp/192.0.2.9:1/198.51.100.7:30001/1/1/5000/stun_join\n',
    )

    await page.goto(openLink())
    await page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: 'Games' }).click()
    await page.getByRole('link', { name: 'Game 2' }).click()
    const row = page.getByRole('list', { name: 'Who’s playing on Game 2' }).getByRole('listitem')
    await expect(row).toHaveCount(1)
    await expect(row).toContainText('Player 1')
    await expect(row).toContainText('edge1')
    await expect(row).toContainText('31 ms')
    await expectNoAxeViolations(page, 'real agent: players reported')
    await shotBoth(page, 'agent-players')

    // The PoP stops reporting: within 6 s the numbers are gone, not frozen.
    pop!.stdin!.write('players\n')
    await expect(row).toHaveCount(0, { timeout: 15_000 })
  } finally {
    game.close()
  }
  consoleLog.length = 0
})

test('a port changed in the app is used at once, and kept', async ({ page, consoleLog }) => {
  const game = createSocket('udp4')
  await new Promise<void>((res) => game.bind(30002, '127.0.0.1', () => res()))
  const got: string[] = []
  game.on('message', (m) => got.push(m.toString()))
  try {
    await page.goto(openLink())
    await page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: 'Games' }).click()
    await page.getByRole('link', { name: 'Game 2' }).click()
    await page.getByRole('region', { name: 'Server', exact: true }).getByRole('button', { name: 'Change port' }).click()
    await page.getByRole('textbox', { name: 'Port your server uses' }).fill('30002')
    await expectNoAxeViolations(page, 'real agent: change port')
    await page.getByRole('button', { name: 'Save' }).click()
    await expect(page.getByText('127.0.0.1:30002')).toBeVisible()
    expect(readFileSync(join(dir, 'agent.toml'), 'utf8')).toContain('127.0.0.1:30002')
    // The player from before, still on, and a new one: both reach the new port.
    for (const [ip, text] of [['203.0.113.50', 'before'], ['203.0.113.51', 'new']] as const) {
      pop!.stdin!.write(`inject valid ${udpPacket(ip, 40000, '198.51.100.7', 30001, Buffer.from(text))}\n`)
    }
    await expect.poll(() => [...got].sort()).toEqual(['before', 'new'])
    await page.getByRole('link', { name: 'Connection' }).click()
    await expect(page.getByText('Game 2 now uses port 30002.')).toBeVisible()
  } finally {
    game.close()
  }
  consoleLog.length = 0
})

test('PROXY protocol chosen in the app is sent at once, and kept', async ({ page, consoleLog }) => {
  const game = createSocket('udp4')
  await new Promise<void>((res) => game.bind(30002, '127.0.0.1', () => res()))
  const got: Buffer[] = []
  game.on('message', (m) => got.push(m))
  const send = (text: string) => pop!.stdin!.write(`inject valid ${udpPacket('203.0.113.52', 40000, '198.51.100.7', 30001, Buffer.from(text))}\n`)
  try {
    await page.goto(openLink())
    await page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: 'Games' }).click()
    await page.getByRole('link', { name: 'Game 2' }).click()
    await page.getByText('Advanced', { exact: true }).click()
    const list = page.getByRole('combobox', { name: 'PROXY protocol' })
    await expect(list.getByRole('option')).toHaveText(['Off', 'Version 2'])
    await list.selectOption('Version 2')
    await expect(page.getByText('PROXY protocol saved.')).toBeAttached()
    await expect(list).toHaveValue('v2')
    await expectNoAxeViolations(page, 'real agent: PROXY protocol')
    await shotBoth(page, 'agent-proxy-protocol')
    expect(readFileSync(join(dir, 'agent.toml'), 'utf8')).toContain('proxy_protocol_udp = "v2"')
    send('with')
    await expect.poll(() => got.length).toBe(1)
    // Version 2, PROXY, IPv4, UDP, 12 bytes of addresses, then the player's address.
    expect(got[0]!.subarray(0, 20).toString('hex')).toBe('0d0a0d0a000d0a515549540a2112000c' + 'cb007134')
    expect(got[0]!.subarray(28).toString()).toBe('with')

    await list.selectOption('Off')
    await expect(list).toHaveValue('off')
    await expect.poll(() => readFileSync(join(dir, 'agent.toml'), 'utf8')).toContain('proxy_protocol_udp = "off"')
    send('without')
    await expect.poll(() => got.at(-1)?.toString()).toBe('without')
  } finally {
    game.close()
  }
  consoleLog.length = 0
})

test('the app says when Overlobby stops, and comes back with it', async ({ page, consoleLog }) => {
  await page.goto(openLink())
  await expect(page.getByRole('heading', { level: 1, name: 'Overview' })).toBeVisible()
  await stopAgent()
  await expect(page.getByRole('heading', { level: 1, name: 'The host app isn’t running' })).toBeVisible()
  await shotBoth(page, 'agent-stopped')
  const r = spawnSync(OVERLOBBY, ['open', '--no-browser', ...args()], { encoding: 'utf8' })
  expect(r.status).not.toBe(0)
  expect(r.stderr).toContain('Overlobby is not running')

  // A page's access ends with the agent: it takes a new link.
  await startAgent(popPort)
  await expect(page.getByRole('heading', { level: 1, name: 'Open this page again' })).toBeVisible({ timeout: 15_000 })
  // In the same tab, where only the fragment changes.
  await page.goto(openLink())
  await expect(page.getByRole('heading', { level: 1, name: 'Overview' })).toBeVisible()
  expect(new URL(page.url()).hash).toBe('')
  // Failed fetches while stopped are logged by Chromium; expected here.
  consoleLog.length = 0
})
