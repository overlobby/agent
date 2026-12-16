// The local API's documents, version 1 (crates/agent/src/local/views.rs).
// Fields are only ever added. String unions may gain values: code that
// switches on them always has a fallback for values it does not know.

export type OverallState =
  | 'online'
  | 'connecting'
  | 'offline'
  | 'not_set_up'
  | 'waiting_for_network'
  | 'paused'
  | 'update_needed'
  /** The host app has no list of our locations yet. */
  | 'no_locations'

export interface Status {
  api_version: number
  state: OverallState
  agent_state: string
  setup: { done: boolean; account: string | null }
  this_pc: { name: string; fingerprint: string; version: string; config_file: string; app_port: number }
  players_online: number
  servers: number
  uptime_s: number
  /** The account dashboard's address, when the agent's settings name it. */
  dashboard_url: string | null
  /** Boost routing; null: this computer doesn't have it. */
  boost: Boost | null
  update: Update
}

export interface Update {
  /** This computer installs updates. Otherwise (Docker, a hand-started host app) it only hears about them. */
  can_install: boolean
  /** They install by themselves when nobody is playing. */
  auto: boolean
  /** A newer version; null: none that we know of. */
  ready: string | null
  installing: boolean
  /** "Check for updates" has no result yet. */
  checking: boolean
  /** The last try failed; it's tried again by itself. Without `ready`, it was the check. */
  error: string | null
  /** This version didn't work here, so the old one was put back. */
  undone: string | null
}

export interface Boost {
  /** What the user chose. */
  on: boolean
  state: 'off' | 'starting' | 'on' | 'failed'
  error: string | null
  /** The location the user wants games to use, an id in `places`; null: the best one for each game. */
  chosen: number | null
  /** The location of the latest open connection; null: nothing is open. */
  location: string | null
  /** The ping it saves; null: not known. */
  saved_ms: number | null
  /** The way that connection takes; null: nothing is open. */
  way: BoostWay | null
  /** Our locations, as last measured from this computer. Empty while it isn't on. */
  places: BoostPlace[]
}

export interface BoostPlace {
  id: number
  name: string
  /** null: it did not answer. */
  ping_ms: number | null
}

export interface BoostWay {
  /** The location the game would have used. */
  usual: string | null
  /** The location the host is connected to. */
  home: string | null
  /** From `location` to `home`; 0 when they are the same. */
  between_ms: number | null
  /** From `home` to the host. */
  host_ms: number | null
  /** Oldest first, one value per step_s, 100 at most. Empty for the first seconds. */
  history: {
    step_s: number
    /** From this computer to `location`; null where it didn't answer. */
    ping_ms: (number | null)[]
    down_bps: number[]
    up_bps: number[]
  }
}

export type ServerState = 'ready' | 'game_server_off' | 'needs_setup' | 'offline'
export type ServerProblem =
  | 'no_local_target'
  | 'cannot_resolve'
  | 'no_public_address'
  /** A Minecraft: Bedrock server on a game of another kind: not served. */
  | 'bedrock_server'
  | 'game_server_not_answering'
  | 'not_connected'
  | 'not_set_up'

export interface Server {
  id: string
  name: string
  game: { profile: string; name: string | null } | null
  join: { address: string | null; kind: 'hostname' | 'ip_port' | 'none' }
  local_target: string | null
  state: ServerState
  problem: ServerProblem | null
  /** Whether its game server runs; null: we can't tell. */
  server_running: boolean | null
  players_online: number | null
  /** Each player's ping and way in while a location reports them; null otherwise. */
  players: null | PlayerDetail[]
  /** This computer to the game server; null: not measured. */
  local_ping_ms: number | null
  ports: Port[]
  /** The port the game itself has to run on, for one that only works on the number players type. null: any. */
  needs_port: number | null
  /** How many ports its server uses, counted from the one it runs on. */
  port_span: number
  /** Ports next to the game's own, for mods such as voice chat. The website adds them. */
  extras: Extra[]
}

export interface Extra {
  profile: string
  name: string | null
  protocols: Port['protocol'][]
  /** Where players reach it; null: not known. */
  address: string | null
  local_target: string | null
}

export type ProxyVersion = 'off' | 'v1' | 'v2'

export interface Port {
  protocol: 'tcp' | 'udp'
  public: string | null
  count: number
  /** The PROXY protocol header the game server gets here. */
  proxy_protocol: ProxyVersion
}

/** One player, from the locations' player reports. */
export interface PlayerDetail {
  /** An anonymous id, stable for the session. */
  id: string
  /** The player's ping to the location they join through. null: not measured. */
  ping_ms: number | null
  /** Location ids from this PC to the player, nearest to this PC first. */
  via: number[]
  /** ping_ms over the last 10 minutes, oldest first; null for a missing reading. */
  history_ms: (number | null)[]
  /** Name of the location they join through (it may not be one this computer links to). */
  entry_name: string | null
  /** Seconds since ping_ms was measured. */
  ping_age_s: number | null
  /** ping_ms was measured when the player joined, not since. */
  ping_at_join: boolean
  /** ping_ms is older than the location keeps it fresh. */
  ping_stale: boolean
  /** Player to game server, when every leg is measured. */
  estimate_ms: number | null
  /** Seconds since the player connected. */
  connected_for_s: number | null
}

/** Who played a game lately. */
export interface PlayerHistory {
  days: number
  /** All visits; `visits` has the latest ones. */
  total: number
  visits: { ip: string; from_unix_s: number; to_unix_s: number; playing: boolean; banned: boolean }[]
}

/** The last three have no link: being tested, tested but others are better, tested without an answer. */
export type LocationState = 'connected' | 'connecting' | 'waiting' | 'refused' | 'measuring' | 'not_needed' | 'no_answer'

export interface Location {
  id: number | null
  name: string
  state: LocationState
  link_state: string
  in_use: boolean
  ping_ms: number | null
  jitter_ms: number | null
  loss_percent: number
  connected_for_s: number | null
  closing: boolean
  refused: string | null
  /** The last ten minutes; null without a link, or before it was ever up. */
  history: LocationHistory | null
  /** Locations with the same one are next door to each other: neither can be the other's backup. */
  site: string | null
}

/** Who picks the locations. The ids are null when the host app picks, or no longer has the one chosen. */
export interface LocationChoice {
  automatic: boolean
  primary: number | null
  backup: number | null
}

/** Oldest first, one value per step_s, 120 at most; null where nothing was measured. */
export interface LocationHistory {
  step_s: number
  ping_ms: (number | null)[]
  /** Over the minute before each point. null also while too little was sent to tell. */
  loss_percent: (number | null)[]
  /** Bits per second from players to this computer: what they use, not how fast the connection could go. */
  down_bps: (number | null)[]
  /** Bits per second from this computer to players. */
  up_bps: (number | null)[]
}

export interface KnownGame {
  profile: string
  name: string
  /** The game's usual port; null for the generic ones. */
  port: number | null
  protocol: 'tcp' | 'udp'
  /** Something listens on that port on this computer. null: unknown. */
  running: boolean | null
}

export interface Games {
  games: KnownGame[]
  /** The website page that adds a server. */
  add_url: string | null
}

export interface Connections {
  locations: Location[]
  /** null: there is nothing to choose. */
  choice: LocationChoice | null
  switches: number
  last_switch: { from: string | null; to: string | null; gap_ms: number; ago_s: number } | null
}

export type EventLevel = 'info' | 'good' | 'warning' | 'problem'

export interface AgentEvent {
  seq: number
  at_unix_ms: number
  kind: string
  level: EventLevel
  text: string
  data: Record<string, unknown> | null
}

export interface Events {
  events: AgentEvent[]
  last_seq: number
}

export interface Check {
  name: string
  result: 'ok' | 'warn' | 'fail'
  detail: string
  /** What is wrong, where the name alone does not say it. Left out when there is nothing to add. */
  code?: 'not_answering'
  /** Left out for checks that are not about one game. */
  tunnel_id?: number
}

export interface Doctor {
  ran_at_unix_ms: number
  checks: Check[]
}

export type ClaimState = 'idle' | 'starting' | 'waiting' | 'approved' | 'failed' | 'cancelled'

export interface Claim {
  state: ClaimState
  code: string | null
  approval_url: string | null
  approval_page: string | null
  expires_in_s: number | null
  fingerprint: string
  account: string | null
  error: { code: string; detail: string } | null
}

export interface ApiErrorBody {
  error: { code: string; message: string }
}
