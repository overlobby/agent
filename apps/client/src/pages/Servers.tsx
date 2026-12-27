import { Link } from 'react-router'
import { GameBadge, Icon } from '../ui/index.ts'
import { useGames, useServers } from '../api/queries.ts'
import type { KnownGame, Server, Status } from '../api/types.ts'
import { Copy, DidNotLoad } from '../components/bits.tsx'
import { AddOnWebsite, NoGames } from '../components/NoGames.tsx'
import { NotOnline } from '../components/game-parts.tsx'
import { Screen } from '../components/Shell.tsx'
import { Suggestion, useSuggestion } from '../components/Suggestion.tsx'
import { safeLink } from '../links.ts'
import { answer } from '../fix.ts'
import { gameName, serverName, serverState } from '../words.ts'

export function Servers({ status }: { status: Status }) {
  const servers = useServers()
  const games = useGames().data
  const add = safeLink(games?.add_url ?? null)
  const list = servers.data ?? []
  const online = status.state === 'online'
  const found = useSuggestion(servers.data, games, add)
  const suggested = online ? found : null
  return (
    <Screen
      title="Games"
      aside={list.length > 0 && add ? <AddOnWebsite href={add} /> : null}
    >
      <NotOnline status={status} />
      {suggested ? <Suggestion of={suggested} first={list.length === 0} /> : null}
      {servers.isError ? (
        <DidNotLoad />
      ) : servers.isPending ? null : list.length === 0 ? (
        // A computer just paired hears of its games once it is online.
        !online || !games || suggested ? null : <NoGames games={games} add={add} />
      ) : (
        <ul className="servers">
          {list.map((s) => (
            <Row key={s.id} server={s} servers={list} games={games?.games ?? []} status={status} />
          ))}
        </ul>
      )}
    </Screen>
  )
}

/** One game. The whole row opens its page; copying the address doesn't. */
function Row({ server, servers, games, status }: { server: Server; servers: Server[]; games: KnownGame[]; status: Status }) {
  const name = serverName(server)
  const game = gameName(server) ?? 'Custom game'
  const state = serverState(server)
  // While this computer is offline the notice above says so once, for every game.
  const fix = server.problem && status.state === 'online' ? answer({ status, server, servers, games, connections: undefined, website: undefined }).title : null
  const detail = fix ?? state.detail
  return (
    <li className="server" aria-labelledby={`server-${server.id}`}>
      <span title={game}>
        <GameBadge game={server.game?.profile ?? 'custom'} name={game} />
      </span>
      <div className="server__text">
        <h2 id={`server-${server.id}`}>
          <Link className="server__link" to={`/games/${encodeURIComponent(server.id)}`} draggable={false}>
            {name}
          </Link>
        </h2>
        <span className="sr">{game}</span>
        {server.join.address ? <Copy address value={server.join.address} label={`Copy address of ${name}`} /> : <p className="server__none">No address yet</p>}
      </div>
      <div className="server__state">
        <p>
          <i className={`dot is-${state.status}`} />
          {state.label}
        </p>
        {detail ? <p>{detail}</p> : null}
      </div>
      <Icon name="chevron-right" size={16} className="server__open" />
    </li>
  )
}
