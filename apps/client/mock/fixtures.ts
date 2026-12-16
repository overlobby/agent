// Example data for development and tests only. The product never shows
// these: it shows what the running Overlobby sends.
//
// `live_route` and `backup_route` are TEST DATA with made-up numbers in the
// shapes the agent sends while its locations report players. They exist so the
// populated "Who's playing" view is tested and screenshotted
// without a PoP; browser/agent.spec.ts checks the same view against the
// real agent.

import type { AgentEvent, BoostWay, Check, Claim, Connections, Extra, Games, Location, LocationChoice, LocationHistory, PlayerDetail, PlayerHistory, Server, Status } from '../src/api/types.ts'

export const SCENARIOS = [
  'online',
  'not_set_up',
  'connecting',
  'offline',
  'no_servers',
  'problems',
  'wrong_port',
  'waiting_for_network',
  'testing',
  'no_locations',
  'live_route',
  'backup_route',
  'worldwide',
] as const
export type Scenario = (typeof SCENARIOS)[number]

const NOW = Date.UTC(2026, 11, 13, 15, 0, 0)

const BOOST_PLACES = [
  { id: 1, name: 'lon1', ping_ms: 14 },
  { id: 2, name: 'ams1', ping_ms: 21 },
  { id: 3, name: 'fra1', ping_ms: 18 },
  { id: 4, name: 'mad1', ping_ms: 37 },
  { id: 5, name: 'waw1', ping_ms: 41 },
]
const wave = (n: number, f: (i: number) => number) => Array.from({ length: n }, (_, i) => f(i))
const BOOST_WAY: BoostWay = {
  usual: 'lon1',
  home: 'waw1',
  between_ms: 15.2,
  host_ms: 4.1,
  history: {
    step_s: 6,
    ping_ms: wave(100, (i) => 18 + Math.round(20 * Math.sin(i / 5) + (i % 17 === 0 ? 60 : 0)) / 10),
    down_bps: wave(100, (i) => 620_000 + Math.round(180_000 * Math.sin(i / 7) + 60_000 * Math.sin(i * 1.7))),
    up_bps: wave(100, (i) => 130_000 + Math.round(30_000 * Math.sin(i / 4))),
  },
}

export function status(s: Scenario): Status {
  const base: Status = {
    api_version: 1,
    state: 'online',
    agent_state: 'serving',
    setup: { done: true, account: 'sam@example.com' },
    this_pc: {
      name: 'Sams-PC',
      fingerprint: '0219-fba7-0241-53af',
      version: '0.4.0',
      config_file: '/home/sam/.config/overlobby/agent.toml',
      app_port: 47844,
    },
    players_online: 3,
    servers: 2,
    uptime_s: 5400,
    dashboard_url: null,
    boost: { on: true, state: 'on', error: null, chosen: null, location: null, saved_ms: null, way: null, places: BOOST_PLACES },
    update: { can_install: true, auto: true, ready: null, installing: false, checking: false, error: null, undone: null },
  }
  switch (s) {
    case 'online':
    case 'worldwide':
    case 'wrong_port':
      return base
    case 'not_set_up':
      return { ...base, state: 'not_set_up', setup: { done: false, account: null }, players_online: 0, servers: 0 }
    case 'connecting':
      return { ...base, state: 'connecting', agent_state: 'connecting', players_online: 0 }
    case 'offline':
      return { ...base, state: 'offline', agent_state: 'isolated', players_online: 0 }
    case 'no_servers':
      return { ...base, players_online: 0, servers: 0 }
    case 'problems':
      return { ...base, boost: { on: true, state: 'failed', error: 'cannot make the network adapter: The system cannot find the file specified. (os error 2)', chosen: null, location: null, saved_ms: null, way: null, places: [] }, players_online: 0 }
    case 'waiting_for_network':
      return { ...base, state: 'waiting_for_network', agent_state: 'unclaimed', players_online: 0 }
    case 'testing':
      return { ...base, state: 'connecting', agent_state: 'selecting', players_online: 0, servers: 0 }
    case 'no_locations':
      return { ...base, state: 'no_locations', agent_state: 'isolated', players_online: 0, servers: 0 }
    case 'live_route':
      return { ...base, boost: { on: true, state: 'on', error: null, chosen: null, location: 'fra1', saved_ms: 23, way: BOOST_WAY, places: BOOST_PLACES }, players_online: 4 }
    case 'backup_route':
      return { ...base, players_online: 1 }
  }
}

const minecraft: Server = {
  id: '1042',
  name: 'cozy-otter',
  game: { profile: 'minecraft-java', name: 'Minecraft: Java Edition' },
  join: { address: 'cozy-otter.example.gg', kind: 'hostname' },
  local_target: '127.0.0.1:25565',
  state: 'ready',
  problem: null,
  server_running: true,
  players_online: 3,
  players: null,
  local_ping_ms: null,
  ports: [{ protocol: 'tcp', public: '198.51.100.7:25565', count: 1, proxy_protocol: 'off' }],
  needs_port: null,
  port_span: 1,
  extras: [],
}

const terraria: Server = {
  id: '1043',
  name: 'brave-heron',
  game: { profile: 'terraria', name: 'Terraria' },
  join: { address: 'brave-heron.example.gg:7777', kind: 'hostname' },
  local_target: '127.0.0.1:7777',
  state: 'ready',
  problem: null,
  server_running: true,
  players_online: 0,
  players: null,
  local_ping_ms: null,
  ports: [{ protocol: 'tcp', public: '198.51.100.7:7777', count: 1, proxy_protocol: 'off' }],
  needs_port: null,
  port_span: 1,
  extras: [],
}

/** A player as the agent sends one: everything unknown but the id. */
const player = (p: Partial<PlayerDetail> & Pick<PlayerDetail, 'id'>): PlayerDetail => ({
  ping_ms: null,
  via: [],
  history_ms: [],
  entry_name: null,
  ping_age_s: null,
  ping_at_join: false,
  ping_stale: false,
  estimate_ms: null,
  connected_for_s: null,
  ...p,
})

// Test data: four players with made-up pings (see the note at the top).
const livePlayers: PlayerDetail[] = [
  player({ id: 'p-1', ping_ms: 24, via: [1, 2], history_ms: [22, 23, 25, 24, 22, 23, 26, 24, 23, 24], entry_name: 'Frankfurt', ping_age_s: 3, estimate_ms: 55, connected_for_s: 4520 }),
  player({ id: 'p-2', ping_ms: 88, via: [1], history_ms: [70, 72, 95, 110, 90, 84, 86, 88, 87, 88], entry_name: 'Amsterdam', ping_age_s: 2, estimate_ms: 112, connected_for_s: 780 }),
  player({ id: 'p-3', ping_ms: 143, via: [1, 2], history_ms: [130, null, null, 150, 160, 141, 150, 139, 145, 143], entry_name: 'Frankfurt', ping_age_s: 4, estimate_ms: 174, connected_for_s: 1260 }),
  // Measured once, when they joined, and only as far as our location.
  player({ id: 'p-4', ping_ms: 47, via: [1], entry_name: 'Amsterdam', ping_age_s: 2100, ping_at_join: true, connected_for_s: 2100 }),
]

const extras: Extra[] = [
  { profile: 'simple-voice-chat', name: 'Simple Voice Chat', protocols: ['udp'], address: 'cozy-otter.example.gg:58240', local_target: '127.0.0.1:24454' },
  { profile: 'generic-tcp', name: 'Generic TCP', protocols: ['tcp'], address: 'cozy-otter.example.gg:41877', local_target: null },
]

export function servers(s: Scenario): Server[] {
  switch (s) {
    case 'online':
    case 'worldwide':
      return [minecraft, terraria]
    case 'live_route':
      return [
        { ...minecraft, players_online: 4, players: livePlayers, local_ping_ms: 0.3, extras },
        { ...terraria, players: [] },
      ]
    case 'backup_route':
      return [
        { ...minecraft, players_online: 1, players: [player({ id: 'p-9', via: [2], entry_name: 'Frankfurt' })] },
        { ...terraria, players: [] },
      ]
    case 'not_set_up':
    case 'no_servers':
    case 'testing':
    case 'no_locations':
      return []
    case 'connecting':
    case 'waiting_for_network':
    case 'offline':
      return [
        { ...minecraft, state: 'offline', problem: 'not_connected', players_online: 0 },
        { ...terraria, state: 'offline', problem: 'not_connected' },
      ]
    case 'wrong_port':
      return [minecraft, { ...terraria, local_target: '127.0.0.1:7778', state: 'game_server_off', problem: 'game_server_not_answering', server_running: false }]
    case 'problems':
      return [
        { ...minecraft, state: 'game_server_off', problem: 'game_server_not_answering', server_running: false, players_online: 0 },
        {
          ...terraria,
          id: '1044',
          name: '',
          game: null,
          join: { address: '198.51.100.7:30001', kind: 'ip_port' },
          local_target: null,
          state: 'needs_setup',
          problem: 'no_local_target',
        },
      ]
  }
}

/**
 * Made-up numbers: ten minutes around one ping and traffic (Mbps to players),
 * with `lost` percent going missing in the last minutes. `from` is the first
 * reading there is: nothing was connected before it.
 */
function history(ping: number, mbps: number, lost = 0, from = 0): LocationHistory {
  // The latest reading is the plain number, so that tests can name it.
  const wave = (i: number, every: number) => (i === 119 ? 0 : Math.sin(i / every) + Math.sin(i / (every / 3.7)) / 2)
  const at = (f: (i: number) => number) => Array.from({ length: 120 }, (_, i) => (i < from ? null : f(i)))
  const round1 = (n: number) => Math.round(n * 10) / 10
  return {
    step_s: 5,
    ping_ms: at((i) => (i === 119 ? ping : round1(ping * (1 + wave(i, 9) / 25) + (i % 37 === 0 ? 14 : 0)))),
    loss_percent: at((i) => (i < 90 ? 0 : i === 119 ? lost : round1(lost * Math.max(0, 1 + wave(i, 5) / 2)))),
    up_bps: at((i) => Math.round(mbps * 1e6 * (1 + wave(i, 7) / 6))),
    down_bps: at((i) => Math.round(mbps * 2e5 * (1 + wave(i, 5) / 6))),
  }
}

/** `choice`: what was chosen in the app, if anything. The mock moves to it at once. */
export function connections(s: Scenario, choice: LocationChoice | null = null): Connections {
  const c = { choice: choice ?? { automatic: true, primary: null, backup: null }, ...locations(s) }
  if (!choice || choice.automatic) return c
  const link = c.locations.find((l) => l.in_use)
  const moved = c.locations.map((l): Location => {
    const role = l.id === choice.primary ? 'main' : l.id === choice.backup ? 'backup' : null
    if (l.ping_ms === null || !link) return l
    if (!role) return { ...l, state: 'not_needed', link_state: 'none', in_use: false, connected_for_s: null, history: null }
    return { ...l, state: 'connected', link_state: 'up', in_use: role === 'main', connected_for_s: 5, history: history(l.ping_ms, role === 'main' ? 1 : 0) }
  })
  // The main one doesn't answer: the old one stays.
  return moved.some((l) => l.in_use) ? { ...c, locations: moved } : c
}

function locations(s: Scenario): Omit<Connections, 'choice'> {
  const ams = {
    id: 1,
    name: 'Amsterdam',
    state: 'connected' as const,
    link_state: 'up',
    in_use: true,
    ping_ms: 23.4,
    jitter_ms: null,
    loss_percent: 0,
    connected_for_s: 5300,
    closing: false,
    refused: null,
    history: history(23.4, 1),
    site: null,
  }
  const fra = { ...ams, id: 2, name: 'Frankfurt', in_use: false, ping_ms: 31.2, loss_percent: 3.1, connected_for_s: 5310, history: history(31.2, 0, 2.4) }
  const other = (id: number, name: string, state: Location['state'], ping_ms: number | null): Location => ({
    ...ams,
    id,
    name,
    state,
    ping_ms,
    link_state: 'none',
    in_use: false,
    connected_for_s: null,
    history: null,
  })
  switch (s) {
    case 'testing':
      return {
        locations: [other(1, 'Amsterdam', 'measuring', 23), other(2, 'Frankfurt', 'measuring', 31), other(3, 'London', 'measuring', null), other(4, 'Paris', 'measuring', null)],
        switches: 0,
        last_switch: null,
      }
    case 'no_locations':
      return { locations: [], switches: 0, last_switch: null }
    case 'no_servers':
      return { locations: [{ ...ams, history: history(23.4, 0) }, fra, other(3, 'London', 'not_needed', 38), other(4, 'Paris', 'no_answer', null)], switches: 0, last_switch: null }
    case 'worldwide':
      // Named as the production locations are.
      return {
        locations: [
          { ...ams, id: 3, name: 'lon1', ping_ms: 8.6, history: history(8.6, 24, 0.8) },
          { ...fra, id: 4, name: 'fra1', ping_ms: 19, loss_percent: 0, history: history(19, 0) },
          other(2, 'lax1', 'not_needed', 141),
          other(1, 'nyc1', 'not_needed', 76),
          other(5, 'sin1', 'no_answer', null),
        ],
        switches: 0,
        last_switch: null,
      }
    case 'problems':
      return { ...locations('online'), locations: [{ ...ams, history: history(160, 1, 3.4) }, fra] }
    case 'online':
    case 'wrong_port':
      return { locations: [ams, fra], switches: 1, last_switch: { from: 'Frankfurt', to: 'Amsterdam', gap_ms: 850, ago_s: 4200 } }
    case 'live_route':
      // Test data: the backup is connected too (see the note at the top).
      return {
        locations: [{ ...ams, jitter_ms: 2.1 }, { ...fra, jitter_ms: null }],
        switches: 1,
        last_switch: { from: 'Frankfurt', to: 'Amsterdam', gap_ms: 850, ago_s: 4200 },
      }
    case 'backup_route':
      // Test data: Amsterdam stopped answering a minute and a half ago.
      return {
        locations: [
          { ...ams, state: 'waiting', link_state: 'backoff', in_use: false, ping_ms: null, connected_for_s: null },
          { ...fra, in_use: true, loss_percent: 0, connected_for_s: 90, history: history(31.2, 0.4, 6, 8) },
        ],
        switches: 2,
        last_switch: { from: 'Amsterdam', to: 'Frankfurt', gap_ms: 750, ago_s: 90 },
      }
    case 'connecting':
      return {
        locations: [{ ...ams, history: null, state: 'connecting', link_state: 'handshaking', in_use: false, ping_ms: null, connected_for_s: null }],
        switches: 0,
        last_switch: null,
      }
    case 'offline':
      return {
        locations: [
          { ...ams, state: 'waiting', link_state: 'backoff', in_use: false, ping_ms: null, connected_for_s: null },
          { ...fra, state: 'waiting', link_state: 'backoff', ping_ms: null, connected_for_s: null },
        ],
        switches: 0,
        last_switch: null,
      }
    case 'not_set_up':
    case 'waiting_for_network':
      return {
        locations: [{ ...ams, state: 'refused', link_state: 'refused', in_use: false, ping_ms: null, connected_for_s: null, refused: 'unknown_agent' }],
        switches: 0,
        last_switch: null,
      }
  }
}

export function events(s: Scenario): AgentEvent[] {
  if (s === 'not_set_up') {
    return [{ seq: 1, at_unix_ms: NOW - 60_000, kind: 'started', level: 'info', text: 'Overlobby 0.4.0 started', data: { version: '0.4.0' } }]
  }
  return [
    { seq: 1, at_unix_ms: NOW - 5_400_000, kind: 'started', level: 'info', text: 'Overlobby 0.4.0 started', data: { version: '0.4.0' } },
    { seq: 2, at_unix_ms: NOW - 5_399_000, kind: 'online', level: 'good', text: 'Online through Frankfurt', data: { location: 'Frankfurt' } },
    { seq: 3, at_unix_ms: NOW - 5_398_000, kind: 'server_added', level: 'good', text: 'Server cozy-otter added', data: { id: '1042', name: 'cozy-otter' } },
    { seq: 4, at_unix_ms: NOW - 4_200_000, kind: 'switched_location', level: 'warning', text: 'Switched from Frankfurt to Amsterdam', data: { from: 'Frankfurt', to: 'Amsterdam', gap_ms: 850 } },
    { seq: 5, at_unix_ms: NOW - 120_000, kind: 'server_added', level: 'good', text: 'Server brave-heron added', data: { id: '1043', name: 'brave-heron' } },
  ]
}

export function checks(s: Scenario): Check[] {
  const ok: Check[] = [
    { name: 'config', result: 'ok', detail: '/home/sam/.config/overlobby/agent.toml (1 tunnels configured)' },
    { name: 'identity', result: 'ok', detail: 'fingerprint 0219-fba7-0241-53af' },
    { name: 'claim', result: 'ok', detail: 'claimed by sam@example.com' },
    { name: 'local target', result: 'ok', detail: 'tunnel 1042: 127.0.0.1:25565 accepts TCP connections', tunnel_id: 1042 },
  ]
  if (s === 'problems') {
    return [
      ok[0]!,
      ok[1]!,
      ok[2]!,
      {
        name: 'local target',
        result: 'warn',
        detail: 'tunnel 1042: nothing uses 127.0.0.1:25565, for TCP or UDP: start the game server',
        code: 'not_answering',
        tunnel_id: 1042,
      },
    ]
  }
  if (s === 'not_set_up') return [ok[0]!, ok[1]!, { name: 'claim', result: 'warn', detail: 'not claimed; run `overlobby claim`' }]
  return ok
}

export function games(s: Scenario): Games {
  const g = (profile: string, name: string, port: number | null, protocol: 'tcp' | 'udp') => ({
    profile,
    name,
    port,
    protocol,
    running: port === null ? null : s !== 'problems' && profile !== 'factorio' && profile !== 'minecraft-bedrock',
  })
  return {
    games: [
      g('factorio', 'Factorio', 34197, 'udp'),
      g('generic-tcp', 'Generic TCP', null, 'tcp'),
      g('generic-tcp-udp', 'Generic TCP + UDP', null, 'tcp'),
      g('generic-udp', 'Generic UDP', null, 'udp'),
      g('minecraft-bedrock', 'Minecraft: Bedrock Edition', 19132, 'tcp'),
      g('minecraft-java', 'Minecraft: Java Edition', 25565, 'tcp'),
      // Shares its port with other games, so nobody knows which one runs.
      { ...g('satisfactory', 'Satisfactory', 7777, 'udp'), running: null },
      g('terraria', 'Terraria', 7777, 'tcp'),
    ],
    add_url: s === 'problems' ? null : 'https://dashboard.example.gg/tunnels/new',
  }
}

export const IDLE_CLAIM: Claim = {
  state: 'idle',
  code: null,
  approval_url: null,
  approval_page: null,
  expires_in_s: null,
  fingerprint: '0219-fba7-0241-53af',
  account: null,
  error: null,
}

export function waitingClaim(): Claim {
  return {
    ...IDLE_CLAIM,
    state: 'waiting',
    code: 'WDJB-MJHT',
    approval_url: 'https://dashboard.example.gg/claim?code=WDJB-MJHT',
    approval_page: 'https://dashboard.example.gg/claim',
    expires_in_s: 598,
  }
}

/** Made-up visits to the first game, over the last week. */
export function visits(s: Scenario, id: string): PlayerHistory['visits'] {
  if (s === 'no_servers' || id !== minecraft.id) return []
  const now = Math.floor(Date.now() / 1000)
  // Hours ago, minutes long, last number of the IP.
  return (
    [
      [1.2, 72, 14],
      [0.4, 24, 87],
      [5, 48, 203],
      [26, 190, 14],
      [27, 12, 55],
      [47, 95, 87],
      [49, 31, 146],
      [73, 240, 14],
      [98, 64, 203],
      [121, 18, 91],
    ] as const
  ).map(([ago, long, n], i) => ({ ip: `203.0.113.${n}`, from_unix_s: now - ago * 3600, to_unix_s: now - ago * 3600 + long * 60, playing: i < 2, banned: n === 146 }))
}
