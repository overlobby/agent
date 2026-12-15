import { useEffect, useRef, useState } from 'react'
import { GameBadge, gameAuraStyle, Icon } from '../ui/index.ts'
import { LocalApiError } from '../api/client.ts'
import { useConnections, useGames, useServers, useSetPort, useWebsite } from '../api/queries.ts'
import type { Server, Status } from '../api/types.ts'
import { answer } from '../fix.ts'
import { placeName } from '../places.ts'
import { gameName, portError, serverState } from '../words.ts'
import { Spinner } from './bits.tsx'
import { Flag } from './LocationPicker.tsx'

/** The host app looks at the new port at once, and this page asks every 2 seconds. */
const SETTLES_MS = 5000

/** The game's picture, whether players can join, and the one thing to do about it. */
export function Fix({ server, status, onAskPort }: { server: Server; status: Status; onAskPort: () => void }) {
  const online = status.state === 'online'
  const servers = useServers().data ?? []
  const games = useGames().data?.games ?? []
  const connections = useConnections().data
  const website = useWebsite(status.state === 'offline').data
  const save = useSetPort()
  const { reset } = save
  // The port changed some other way (the port form): an earlier failure no longer applies.
  useEffect(() => reset(), [server.local_target, reset])
  const [settling, setSettling] = useState(false)
  const title = useRef<HTMLHeadingElement>(null)
  useEffect(() => {
    if (!settling) return
    const id = setTimeout(() => setSettling(false), SETTLES_MS)
    return () => clearTimeout(id)
  }, [settling])

  const a = answer({ status, server, servers, games, connections, website })
  const checking = online && (save.isPending || (settling && server.problem !== null))
  const usePort = () => {
    if (!a.ports) return
    // The button goes away, and focus with it.
    title.current?.focus()
    save.mutate({ id: server.id, port: Number(a.ports.to) }, { onSuccess: () => setSettling(true) })
  }
  // Only about the port it tried: the one to use may be another by now.
  const error = save.isError && a.action && save.variables.port === Number(a.ports?.to) ? portError(save.error instanceof LocalApiError ? save.error.code : 'unexpected') : null
  return (
    <section className="fix" aria-label="Can players join?">
      <Banner server={server} />
      <div className={`fix__answer is-${checking ? 'plain' : a.tone}`}>
        <span className="fix__icon">{checking || !a.icon ? <Spinner /> : <Icon name={a.icon} size={36} />}</span>
        <div className="fix__text">
          <div role="status">
            <h2 ref={title} tabIndex={-1}>
              {checking ? 'Checking…' : a.title}
            </h2>
            {checking ? null : (
              <>
                {a.ports ? (
                  <p className="fix__swap">
                    {a.ports.from ? (
                      <>
                        <span className="sr">From port </span>
                        <del>{a.ports.from}</del>
                        <Icon name="arrow-right" size={18} />
                        <span className="sr"> to </span>
                      </>
                    ) : null}
                    <ins>{a.ports.to}</ins>
                  </p>
                ) : null}
                {a.places ? (
                  <p className="fix__swap">
                    <Flag name={a.places.from} />
                    <Icon name="arrow-right" size={18} />
                    <Flag name={a.places.to} />
                    <strong>{placeName(a.places.to)}</strong>
                  </p>
                ) : null}
                {a.body ? <p>{a.body}</p> : null}
              </>
            )}
          </div>
          {error && !checking ? (
            <p role="alert" className="is-bad">
              {error}
            </p>
          ) : null}
          {a.how && !checking ? (
            <details className="more">
              <summary>{online ? 'Why?' : 'Show me how'}</summary>
              <p>{a.how}</p>
            </details>
          ) : null}
        </div>
        {checking ? null : a.action === 'use_port' && !error ? (
          <button type="button" className="btn btn--primary" onClick={usePort}>
            <Icon name="wrench" size={18} />
            Fix it
          </button>
        ) : a.action ? (
          <button type="button" className="btn btn--plain fix__btn" onClick={onAskPort}>
            {server.local_target ? 'Change port' : 'Set port'}
          </button>
        ) : null}
      </div>
    </section>
  )
}

function Banner({ server }: { server: Server }) {
  const profile = server.game?.profile ?? 'custom'
  const game = gameName(server) ?? 'Custom game'
  const state = serverState(server)
  return (
    <div className="fix__art" style={gameAuraStyle(profile)}>
      <GameBadge game={profile} name={game} size="xl" decorative />
      <div className="fix__game">
        <p>{game}</p>
        <p className="fix__pill">
          <i className={`dot is-${state.status}`} />
          {state.label}
        </p>
      </div>
    </div>
  )
}
