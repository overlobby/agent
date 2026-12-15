import { Icon, PingBadge, pingQuality, sparklineSummary } from '../ui/index.ts'
import type { Location, PlayerDetail, Server } from '../api/types.ts'
import { placeFlag, placeName } from '../places.ts'
import { duration, ago, ping } from '../words.ts'
import { tenMinutes } from './Measures.tsx'
import { Group } from './Shell.tsx'
import { Trend } from './Trend.tsx'

/** `history_ms` has a reading every 10 seconds. */
const TEN_MINUTES = 60

/**
 * Who is playing a game. The big number is the whole way to the host's server,
 * the ping a player feels. When only the way to our location is known, the row
 * shows that and says so: the two are never mixed up.
 */
export function Players({ server, name, locations }: { server: Server; name: string; locations: Location[] }) {
  const players = server.players
  // None, or no location reports them: the panel above says how many.
  if (!players?.length) return null
  return (
    <Group title="Who’s playing" aside={players.some((p) => p.estimate_ms !== null) ? <span className="group__note">To your server, estimated</span> : null}>
      <ul className="players" aria-label={`Who’s playing on ${name}`}>
        {players.map((p, i) => (
          <Player key={p.id} p={p} label={`Player ${i + 1}`} place={entry(p, locations)} />
        ))}
      </ul>
    </Group>
  )
}

/** The location they join through. It may be one this computer has no link to. */
function entry(p: PlayerDetail, locations: Location[]): string {
  return locations.find((l) => l.id === p.via.at(-1))?.name ?? p.entry_name ?? ''
}

function Player({ p, label, place }: { p: PlayerDetail; label: string; place: string }) {
  const where = placeName(place) || 'our location'
  const flag = placeFlag(place)
  const whole = p.estimate_ms
  const shown = whole ?? p.ping_ms
  const history = p.history_ms
  const age = p.ping_at_join ? 'when they joined' : p.ping_stale && p.ping_age_s !== null ? ago(p.ping_age_s) : null
  // The first stretch of the way, unless the big number already is that.
  const first = whole !== null && p.ping_ms !== null ? `${ping(p.ping_ms)} to ${where}` : null
  return (
    <li className="player">
      <span className={`avatar avatar--${hue(p.id)}`} aria-hidden="true">
        <Icon name="user" size={18} />
      </span>
      <div className="player__who">
        <strong>{label}</strong>
        <p>
          {flag ? <img src={flag} alt="" width={16} height={16} draggable={false} /> : <Icon name="globe" size={16} />}
          <span>
            <span className="sr">Joins through </span>
            {placeName(place) || 'Unknown location'}
          </span>
          {p.connected_for_s !== null ? <span>{duration(p.connected_for_s)}</span> : null}
        </p>
      </div>
      <div className={`player__trend is-${pingQuality(shown)}`}>
        {history.filter((v) => v !== null).length > 1 ? <Trend values={tenMinutes(history, TEN_MINUTES)} minSpan={40} label={`Ping of ${label} to ${where}, last 10 minutes: ${sparklineSummary(history)}.`} /> : null}
        {first || (age && shown !== null) ? <p>{first ? (age ? `${first}, measured ${age}` : first) : `Measured ${age}`}</p> : null}
      </div>
      <div className="player__ping">
        <PingBadge ms={shown} label={whole !== null ? 'Ping to your server' : 'Ping'} />
        {whole === null && shown !== null ? <p>to {where}</p> : null}
      </div>
    </li>
  )
}

/** One of six colours, the same for a player as long as they play. */
function hue(id: string): number {
  let h = 0
  for (const c of id) h = (h * 31 + c.charCodeAt(0)) >>> 0
  return h % 6
}
