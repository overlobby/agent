import { formatPercent, lossQuality, type PingQuality } from './ui/index.ts'
import { placeName } from './places.ts'
import type { AgentEvent, Boost, BoostPlace, Check, Extra, KnownGame, Location, OverallState, Port, Server, Status } from './api/types.ts'

// Every sentence the app shows about the host app's state, in one place.
// Voice: a 12-year-old must understand each line:
// short sentences, everyday words, buttons are verbs, errors say what
// happened and what to do. Hosts read "game" (one they added), "server"
// (the program their game runs), "this computer", "location", "pairing code",
// "ping", "route", "the host app". Never: PoP, tunnel, agent, mesh, RTT, claim, profile.

export type HeroStatus = 'online' | 'offline' | 'unknown' | 'checking' | 'attention'

export interface Headline {
  title: string
  body: string
  /** One or two words, under this computer's name. */
  short: string
  status: HeroStatus
}

export function headline(s: Pick<Status, 'state' | 'update'>): Headline {
  const map: Record<OverallState, Headline> = {
    online: { title: 'You’re online', short: 'Online', body: 'Players can join your games.', status: 'online' },
    connecting: { title: 'Connecting…', short: 'Connecting…', body: 'Finding the best location for you.', status: 'checking' },
    offline: { title: 'Can’t reach our locations', short: 'Offline', body: 'Players can’t join right now. Check your internet. If it works, the problem may be ours. We keep trying.', status: 'offline' },
    not_set_up: { title: 'Not set up yet', short: 'Not set up yet', body: 'Pair this computer with your account. Then players can join.', status: 'attention' },
    waiting_for_network: {
      title: 'Almost ready',
      short: 'Almost ready',
      body: 'Your account knows this computer now. Our locations will in a minute or two.',
      status: 'checking',
    },
    no_locations: {
      title: 'No locations to connect to',
      short: 'No locations',
      body: 'The host app has no list of our locations yet, so players can’t join.',
      status: 'offline',
    },
    paused: { title: 'Your account is paused', short: 'Account paused', body: 'Players can’t join right now. Sign in on the website to see why.', status: 'attention' },
    update_needed: {
      title: 'Update needed',
      short: 'Update needed',
      body: `This host app is too old to connect. ${s.update.can_install ? 'Update it in Settings.' : 'Get the new one from the website.'}`,
      status: 'attention',
    },
  }
  return map[s.state] ?? { title: 'Status unknown', short: 'Status unknown', body: 'We can’t tell if players can join right now.', status: 'unknown' }
}

// ---------------------------------------------------------------- gate

/** The host app runs, but didn't answer in time: busy, or closing. Players may still be on. */
export const BUSY = {
  title: 'The host app isn’t answering',
  body: 'It may be busy or closing. We can’t tell if players can join. This page comes back by itself.',
}

// ------------------------------------------------------------- servers

export function serverName(s: Pick<Server, 'name' | 'id'>): string {
  return s.name || `Game ${s.id}`
}

export function gameName(s: Pick<Server, 'game'>): string | null {
  if (!s.game) return null
  return s.game.name ?? s.game.profile
}

export type ServerPill = 'online' | 'offline' | 'attention' | 'unknown'

/** The server's pill: a status, its words and an optional second fact. */
export function serverState(s: Pick<Server, 'state' | 'players_online'>): { status: ServerPill; label: string; detail: string | null } {
  switch (s.state) {
    case 'ready':
      return { status: 'online', label: 'Online', detail: playing(s.players_online) }
    case 'game_server_off':
      return { status: 'offline', label: 'Offline', detail: null }
    case 'needs_setup':
      return { status: 'attention', label: 'Needs a fix', detail: null }
    case 'offline':
      return { status: 'offline', label: 'Offline', detail: null }
    default:
      return { status: 'unknown', label: 'Status unknown', detail: null }
  }
}

/** Why a port wasn't changed, and what to do. */
export function portError(code: string): string {
  switch (code) {
    case 'bad_port':
      return 'Type a port from 1 to 65535.'
    case 'own_port':
      return 'The host app uses that port itself. Choose the one your server uses.'
    case 'settings_broken':
      return 'The settings file has a mistake, so we didn’t change it. Connection shows which line.'
    case 'save_failed':
      return 'The host app isn’t allowed to change its settings file here. You can do it yourself.'
    case 'unknown_server':
      return 'This game isn’t on this computer any more.'
    case 'unknown_extra':
      return 'This port was removed.'
    case 'stopped':
      return 'The host app isn’t running. Start it, then try again.'
    case 'stopping':
    case 'timeout':
      return 'The host app isn’t answering. Try again in a moment.'
    default:
      return 'The port didn’t change. Try again.'
  }
}

/** An extra port by what uses it. One without a mod we know goes by its protocol, as on the website. */
export function extraName(e: Pick<Extra, 'profile' | 'name' | 'protocols'>): string {
  return e.profile.startsWith('generic-') || !e.name ? `Other (${e.protocols.map((p) => p.toUpperCase()).join(' + ')})` : e.name
}

/** Why PROXY protocol wasn't changed, and what to do. */
export function proxyError(code: string): string {
  return code === 'bad_proxy_protocol' || code === 'unexpected' ? 'That didn’t change. Try again.' : portError(code)
}

/** "3 playing". null when we don't know the count. */
export function playing(n: number | null): string | null {
  if (n === null) return null
  return n === 0 ? 'Nobody playing' : `${n} playing`
}

/**
 * What else `overlobby doctor` found about one game. Left out: what `answer`
 * (fix.ts) already says, and a server that isn't answering for a game that only uses UDP: the host app checks those
 * itself, so without a problem it runs or nobody can tell.
 */
export function gameChecks(checks: Check[], s: Pick<Server, 'id' | 'problem'> & { ports: Pick<Port, 'protocol'>[] }): Check[] {
  if (s.problem) return []
  const tcp = s.ports.some((p) => p.protocol === 'tcp')
  return checks.filter((c) => String(c.tunnel_id) === s.id && isProblem(c) && (tcp || c.code !== 'not_answering'))
}

/** "198.51.100.7:30001 to 30004". null when the location didn't say. */
export function publicPort(p: Pick<Port, 'public' | 'count'>): string | null {
  if (!p.public) return null
  const port = Number(p.public.slice(p.public.lastIndexOf(':') + 1))
  return p.count > 1 && Number.isFinite(port) ? `${p.public} to ${port + p.count - 1}` : p.public
}

/**
 * A game that runs here and isn't added: no added game has its type, or
 * already sends players to its port.
 */
export function notAdded(games: KnownGame[], servers: Pick<Server, 'game' | 'local_target'>[]): KnownGame[] {
  return games.filter(
    (g) => g.port !== null && g.running === true && !servers.some((s) => s.game?.profile === g.profile || s.local_target?.endsWith(`:${g.port}`)),
  )
}

// ------------------------------------------------------------ locations

export type LocationPill = 'online' | 'offline' | 'checking' | 'attention' | 'paused' | 'unknown'

export function locationState(l: Pick<Location, 'state' | 'in_use' | 'closing' | 'refused'>): { status: LocationPill; label: string } {
  if (l.in_use) return { status: 'online', label: 'In use' }
  if (l.closing) return { status: 'paused', label: 'Closing' }
  switch (l.state) {
    case 'connected':
      return { status: 'online', label: 'Ready as backup' }
    case 'connecting':
      return { status: 'checking', label: 'Connecting…' }
    case 'measuring':
      return { status: 'checking', label: 'Testing…' }
    case 'not_needed':
      return { status: 'paused', label: 'Not needed' }
    case 'no_answer':
      return { status: 'offline', label: 'Didn’t answer' }
    case 'refused':
      return { status: 'attention', label: l.refused === 'suspended' ? 'Account paused' : 'Doesn’t know this computer yet' }
    case 'waiting':
      return { status: 'offline', label: 'Trying again soon' }
    default:
      // A state newer than this app: say nothing we don't know.
      return { status: 'unknown', label: 'Unknown' }
  }
}

/**
 * A connected location that is clearly faster than the one in use: the host app
 * moves to it after about a minute (clearly_better in crates/agent/src/linkmgr.rs).
 */
export function switchingSoon(l: Pick<Location, 'state' | 'in_use' | 'closing' | 'ping_ms'>, used: Pick<Location, 'ping_ms'> | undefined): boolean {
  if (l.in_use || l.closing || l.state !== 'connected' || l.ping_ms === null || used?.ping_ms == null) return false
  return l.ping_ms * 1.25 + 5 < used.ping_ms
}

/** The main location the host picked: players may still be on another one. */
export function chosenState(l: Location | undefined): { status: LocationPill; label: string } {
  if (!l) return { status: 'attention', label: 'Not available any more' }
  if (l.in_use) return locationState(l)
  if (!l.closing && ['connected', 'connecting', 'not_needed', 'measuring'].includes(l.state)) return { status: 'checking', label: 'Switching to it…' }
  return { status: 'offline', label: 'Can’t reach it right now' }
}

/** A ping in milliseconds, with one decimal under 10 ms; under 0.05 ms reads as "<1 ms". */
export function ping(ms: number): string {
  if (ms < 0.05) return '<1 ms'
  return `${ms < 10 ? ms.toFixed(1) : Math.round(ms)} ms`
}

/**
 * Packet loss of a backup. It sends about 60 test messages a minute, so a single
 * lost one is 1.7 %: that much is still good.
 */
export function backupLossTone(percent: number | null): PingQuality {
  return lossQuality(percent !== null && percent < 2 ? 0 : percent)
}

/** How much packet loss matters to a player, and how it reads: the same as on the website. */
export { lossQuality as lossTone, formatPercent as percent }

/** Traffic, always in Mbps so that two numbers side by side compare. */
export function mbps(bps: number): string {
  const m = bps / 1e6
  if (m > 0 && m < 0.1) return '<0.1 Mbps'
  return `${m > 0 && m < 9.95 ? m.toFixed(1) : Math.round(m)} Mbps`
}

/** A graph in words, for those who can't see it. */
export function trendWords(values: (number | null)[], say: (n: number) => string): string {
  const known = values.filter((v): v is number => v !== null)
  if (known.length === 0) return 'no readings yet'
  const last = values.at(-1) ?? null
  return `lowest ${say(Math.min(...known))}, highest ${say(Math.max(...known))}, ${last === null ? 'no latest reading' : `latest ${say(last)}`}`
}

// -------------------------------------------------------------- boost

const BOOST_WHAT = 'Picks our fastest location when you join a game hosted with us. Your other traffic isn’t touched.'

/** Boost routing's state, for the top of its screen. */
export function boostHeadline(b: Boost): { title: string; body: string | null } {
  if (!b.on) return { title: 'Boost is off', body: 'Your games connect the normal way.' }
  if (b.state === 'failed') return { title: 'Not working right now', body: 'We keep trying. Your games connect the normal way.' }
  if (b.state !== 'on') return { title: 'Starting…', body: 'This takes a few seconds.' }
  if (!b.location) return { title: 'Ready', body: 'Join a game as usual.' }
  const saved = Math.round(b.saved_ms ?? 0)
  return { title: `Playing through ${placeName(b.location)}`, body: saved > 0 ? `${saved} ms faster` : null }
}

/** Why games don't go in at the chosen location right now; null: they do. `using`: where the open game went in. */
export function boostChoiceNote(chosen: BoostPlace, using: string | null): string | null {
  if (chosen.ping_ms === null) return 'No answer. We use the best one until it’s back.'
  return using !== null && using !== chosen.name ? 'Used the next time you join a game.' : null
}

/** Boost in a word or two. */
export function boostShort(b: Pick<Boost, 'on' | 'state'>): string {
  if (!b.on) return 'Off'
  if (b.state === 'failed') return 'Not working'
  return b.state === 'on' ? 'On' : 'Starting…'
}

/** How many games have something to fix. */
export function needFix(n: number): string {
  return n === 1 ? '1 needs a fix' : `${n} need a fix`
}

/** What boost routing does, or is doing now. */
export function boostNote(b: Boost): string {
  if (b.state === 'failed') return 'This isn’t working right now. We keep trying, and your games connect as usual.'
  if (b.state === 'on' && b.location) {
    const faster = Math.round(b.saved_ms ?? 0)
    return `Playing through ${placeName(b.location)}${faster > 0 ? `, ${faster} ms faster` : ''}`
  }
  return BOOST_WHAT
}

// ---------------------------------------------------------------- checks

export interface CheckWords {
  title: string
  fix: string | null
}

/**
 * Every check `overlobby doctor` runs, in plain words with a one-line fix.
 * `names` maps server ids to the names the host knows them by.
 */
export function checkWords(c: Check, names: ReadonlyMap<string, string> = new Map()): CheckWords {
  const gameLabel = (c: Check) => {
    if (c.tunnel_id === undefined) return 'Your game'
    const name = names.get(String(c.tunnel_id))
    return name ? `The game for ${name}` : `Game ${c.tunnel_id}`
  }
  const ok = c.result === 'ok'
  switch (c.name) {
    case 'config':
      return ok
        ? { title: 'Settings file is fine', fix: null }
        : { title: 'The settings file has a mistake', fix: 'Fix the line named in the details. Or move the file away to start fresh.' }
    case 'identity':
      return ok
        ? { title: 'This computer has its key', fix: null }
        : { title: 'This computer has no key yet', fix: 'Restart the host app. It makes one by itself.' }
    case 'claim':
      return ok
        ? { title: 'Paired with your account', fix: null }
        : { title: 'Not paired with your account', fix: 'Restart the host app to set it up.' }
    case 'local target':
      if (ok) return { title: `${gameLabel(c)} is answering`, fix: null }
      if (c.result === 'fail') {
        return { title: `${gameLabel(c)} can’t be found`, fix: 'Check the game’s computer name in the settings file.' }
      }
      return {
        title: `${gameLabel(c)} isn’t answering`,
        fix: 'Start your game server. If it’s running, check its port in the settings file.',
      }
    case 'agent':
      return ok ? { title: 'The host app is running', fix: null } : { title: 'The host app isn’t running', fix: 'Start the host app again.' }
    default:
      return { title: c.name, fix: ok ? null : 'See the details.' }
  }
}

/** Worth showing: anything that isn't fine. */
export function isProblem(c: Check): boolean {
  return c.result !== 'ok'
}

// ---------------------------------------------------------------- events

const str = (v: unknown): string | null => (typeof v === 'string' && v ? v : null)

/** One activity line for an event. Unknown kinds use the host app's own text. */
export function eventText(e: AgentEvent): string {
  const d = e.data ?? {}
  const place = (v: unknown) => (str(v) ? placeName(str(v)!) : null)
  const where = place(d.location) ?? 'a location'
  const game = str(d.name) ?? `Game ${str(d.id) ?? ''}`.trim()
  switch (e.kind) {
    case 'started':
      return 'The host app started.'
    case 'stopping':
      return 'The host app stopped.'
    case 'online':
      return `Online. Connected through ${where}.`
    case 'offline':
      return e.level === 'problem' ? 'Offline. Can’t reach any location.' : 'Connection lost. Reconnecting…'
    case 'switched_location': {
      const gap = typeof d.gap_ms === 'number' ? ` Players waited ${seconds1(d.gap_ms)} seconds.` : ''
      return `Switched from ${place(d.from) ?? 'a location'} to ${place(d.to) ?? 'another'}.${gap}`
    }
    case 'location_lost':
      return `Lost the connection to ${where}.`
    case 'server_added':
      return `${game} added.`
    case 'server_removed':
      return `${game} removed.`
    case 'bedrock_refused':
      return `${game} is a Minecraft: Bedrock server. Add it as that game so players can join.`
    case 'port_changed':
      return typeof d.port === 'number' ? `${game} now uses port ${d.port}.` : `${game} uses another port now.`
    case 'proxy_changed':
      return d.version === 'off' ? `${game}: PROXY protocol is off now.` : `${game} uses PROXY protocol version ${d.version === 'v1' ? 1 : 2} now.`
    case 'not_known_yet':
      return 'Our locations don’t know this computer yet. That takes a minute or two.'
    case 'paused':
      return 'Your account is paused.'
    case 'update_needed':
      return 'The host app needs an update.'
    case 'setup_started':
      return 'Setup started.'
    case 'setup_done':
      return str(d.account) ? `Setup finished. This computer belongs to ${str(d.account)}.` : 'Setup finished.'
    case 'setup_failed':
      return 'Setup didn’t finish.'
    default:
      return e.text
  }
}


// --------------------------------------------------------------- setup

/** A failed setup: what happened and what to do. */
export function claimError(code: string): string {
  switch (code) {
    case 'no_api_url':
      return 'The host app doesn’t know our website’s address. Add it to the settings file, then restart the host app.'
    case 'rejected':
      return 'Someone chose “Not mine: block it” on the website. If that was you by mistake, try again.'
    case 'expired':
      return 'That code has expired. Get a new one.'
    case 'no_internet':
      return 'We can’t reach our website. Check your internet, then try again.'
    case 'already_claimed':
      return 'This computer is already paired with an account. Remove it on the website first to move it.'
    case 'busy':
      return 'Our website is busy. Wait a minute, then try again.'
    case 'save_failed':
      return 'This computer couldn’t save the setup. Restart the host app, then try again.'
    case 'bad_api_url':
      return 'Our website’s address in the settings file is wrong. Fix it, then restart the host app.'
    default:
      return 'Setup didn’t work. Try again.'
  }
}

/** Starting setup was refused: what happened and what to do. */
export function startError(code: string): string {
  switch (code) {
    case 'already_set_up':
      return 'This computer is already set up.'
    case 'stopped':
      return 'The host app isn’t running. Start it, then try again.'
    case 'stopping':
    case 'timeout':
      return 'The host app isn’t answering. Try again in a moment.'
    default:
      return 'Setup didn’t start. Try again.'
  }
}

/**
 * What a bug report carries besides what was typed: exactly what
 * crates/agent/src/local/bugreport.rs `build` puts in. Change both together.
 */
export function reportContents(boost: boolean): string[] {
  return [
    'the host app’s log, settings and activity',
    'the checks under Connection',
    'your games, their addresses and your connection, with your IP address',
    'how many play, their ping and IP addresses',
    'this computer’s name, its system and your account',
    ...(boost ? ['Boost’s log: the games you joined through us'] : []),
  ]
}

/** Installing an update was asked for, and the host app didn't take it. */
export const UPDATE_FAILED = 'The update didn’t start. Try again.'

/** Why a bug report was not sent. What was typed is still there. */
export function reportError(code: string): string {
  switch (code) {
    case 'no_internet':
      return 'We can’t reach our servers. Check your internet, then try again.'
    case 'busy':
      return 'We got too many reports. Try again later.'
    case 'stopped':
      return 'The host app isn’t running. Start it, then try again.'
    case 'stopping':
    case 'timeout':
      return 'The host app isn’t answering. Try again in a moment.'
    default:
      return 'This didn’t send. Try again later.'
  }
}

// ---------------------------------------------------------------- time

/** Milliseconds as seconds with one decimal: 850 -> "0.9". */
export function seconds1(ms: number): string {
  return (Math.round(ms / 100) / 10).toFixed(1)
}

export function ago(seconds: number): string {
  if (seconds < 5) return 'just now'
  if (seconds < 60) return `${Math.floor(seconds)} seconds ago`
  if (seconds < 3600) {
    const m = Math.floor(seconds / 60)
    return m === 1 ? '1 min ago' : `${m} min ago`
  }
  if (seconds < 86400) {
    const h = Math.floor(seconds / 3600)
    return h === 1 ? '1 hour ago' : `${h} hours ago`
  }
  const d = Math.floor(seconds / 86400)
  return d === 1 ? '1 day ago' : `${d} days ago`
}

export function duration(seconds: number): string {
  if (seconds < 60) {
    const s = Math.floor(seconds)
    return s === 1 ? '1 second' : `${s} seconds`
  }
  if (seconds < 3600) return `${Math.floor(seconds / 60)} min`
  if (seconds < 86400) return `${Math.floor(seconds / 3600)} h ${Math.floor((seconds % 3600) / 60)} min`
  const d = Math.floor(seconds / 86400)
  return d === 1 ? '1 day' : `${d} days`
}

/** "Today, 20:14", "Yesterday, 20:14", "Sat 12 Dec, 20:14", in the computer's own way of writing times. */
export function dayAndTime(ms: number, now: number): string {
  const at = new Date(ms)
  const midnight = new Date(now).setHours(0, 0, 0, 0)
  const days = Math.round((midnight - new Date(ms).setHours(0, 0, 0, 0)) / 86_400_000)
  const day = days === 0 ? 'Today' : days === 1 ? 'Yesterday' : at.toLocaleDateString(undefined, { weekday: 'short', day: 'numeric', month: 'short' })
  return `${day}, ${at.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })}`
}
