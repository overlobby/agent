import type { ReactNode } from 'react'
import { Link } from 'react-router'
import { useConnections, useGames, useServers } from '../api/queries.ts'
import type { Status } from '../api/types.ts'
import { DidNotLoad } from '../components/bits.tsx'
import { NotOnline } from '../components/game-parts.tsx'
import { NoGames } from '../components/NoGames.tsx'
import { Place } from '../components/Place.tsx'
import { Group, Screen } from '../components/Shell.tsx'
import { Suggestion, useSuggestion } from '../components/Suggestion.tsx'
import { safeLink } from '../links.ts'
import { boostShort, needFix } from '../words.ts'

/** The app at a glance: who is playing, the games, boost and the connection. Each opens its own screen. */
export function Overview({ status }: { status: Status }) {
  const servers = useServers()
  const games = useGames().data
  const add = safeLink(games?.add_url ?? null)
  const used = useConnections().data?.locations.find((l) => l.in_use)
  const online = status.state === 'online'
  const found = useSuggestion(servers.data, games, add)
  // Only with no games yet: after that it is on Games.
  const suggested = online && servers.data?.length === 0 ? found : null
  // While this computer is offline the notice says so once, for every game.
  const broken = online ? (servers.data ?? []).filter((s) => s.problem).length : 0
  return (
    <Screen title="Overview">
      <NotOnline status={status} />
      {suggested ? <Suggestion of={suggested} first /> : null}
      {servers.isError ? <DidNotLoad /> : null}
      <ul className="tiles">
        <Tile to="/games" name="Playing now" value={online ? status.players_online : 'Unknown'} />
        <Tile to="/games" name="Games" value={servers.data && (online || servers.data.length > 0) ? servers.data.length : 'Unknown'}>
          {broken > 0 ? <span className="is-warn">{needFix(broken)}</span> : null}
        </Tile>
        {status.boost ? <Tile to="/boost" name="Boost" value={boostShort(status.boost)} /> : null}
      </ul>
      {online && used ? (
        <Group title="Connection">
          <ul>
            <Place l={used} soon={false} />
          </ul>
        </Group>
      ) : null}
      {/* A computer just paired hears of its games once it is online. */}
      {online && games && servers.data?.length === 0 && !suggested ? <NoGames games={games} add={add} /> : null}
    </Screen>
  )
}

function Tile({ to, name, value, children }: { to: string; name: string; value: string | number; children?: ReactNode }) {
  return (
    <li>
      <Link to={to} className="tile" draggable={false}>
        <span>{name}</span>
        <strong>{value}</strong>
        {children}
      </Link>
    </li>
  )
}
