import { useState } from 'react'
import { useParams } from 'react-router'
import { Icon } from '../ui/index.ts'
import { useConnections, useDoctor, useGames, useServers } from '../api/queries.ts'
import type { Server, Status } from '../api/types.ts'
import { Copy, Details, DidNotLoad, Item } from '../components/bits.tsx'
import { Fix } from '../components/Fix.tsx'
import { ExtraPorts, LocalPort, ProxyProtocol } from '../components/game-parts.tsx'
import { PlayerHistory } from '../components/PlayerHistory.tsx'
import { Players } from '../components/Players.tsx'
import { Group, Screen } from '../components/Shell.tsx'
import { safeLink } from '../links.ts'
import { checkWords, gameChecks, ping, publicPort, serverName } from '../words.ts'

/** One game: is it working, who is playing, how players reach it and where it runs. */
export function Game({ status }: { status: Status }) {
  const { id } = useParams()
  const servers = useServers()
  const locations = useConnections().data?.locations ?? []
  const [askPort, setAskPort] = useState(false)
  const server = servers.data?.find((s) => s.id === id)
  if (!server) {
    return (
      <Screen title="Game" back>
        {servers.isError ? (
          <DidNotLoad />
        ) : servers.isPending ? null : (
          <div className="empty">
            <Icon name="gamepad" size={36} strokeWidth={1.5} />
            <h2>This game isn’t here any more</h2>
            <p>It was paused, deleted or moved to another computer.</p>
          </div>
        )}
      </Screen>
    )
  }
  const name = serverName(server)
  const online = status.state === 'online'
  return (
    <Screen title={name} back aside={<Manage server={server} status={status} />}>
      {servers.isError ? <DidNotLoad /> : null}
      <Fix server={server} status={status} onAskPort={() => setAskPort(true)} />
      {online ? <Problems server={server} /> : null}
      {online ? <Players server={server} name={name} locations={locations} /> : null}
      <PlayerHistory key={server.id} id={server.id} />
      <Group title="Server">
        <Item label="Address">{server.join.address ? <Copy address value={server.join.address} label={`Copy address of ${name}`} /> : 'No address yet'}</Item>
        <Ports server={server} />
        <LocalPort server={server} configFile={status.this_pc.config_file} open={askPort} setOpen={setAskPort} />
        <ExtraPorts server={server} configFile={status.this_pc.config_file} />
        <Advanced server={server} configFile={status.this_pc.config_file} />
      </Group>
    </Screen>
  )
}

/** Renaming, pausing, deleting and banning need the account, so they are on the website. */
function Manage({ server, status }: { server: Server; status: Status }) {
  const add = safeLink(useGames().data?.add_url ?? null)
  const site = safeLink(status.dashboard_url) ?? add
  if (!site || !server.name) return null
  return (
    <a
      className="btn btn--plain head__end"
      href={new URL(`/tunnels/${encodeURIComponent(server.name)}`, site).href}
      target="_blank"
      rel="noopener noreferrer"
      title="Rename, pause or delete it, or ban players, on the website"
    >
      Manage
      <Icon name="external" size={14} />
    </a>
  )
}

/** What else the checks found, once nothing stops players. */
function Problems({ server }: { server: Server }) {
  // Run again when the problem is gone, and never show what an earlier run said.
  const doctor = useDoctor(!server.problem)
  const checks = doctor.isFetching ? [] : gameChecks(doctor.data?.checks ?? [], server)
  const names = new Map([[server.id, serverName(server)]])
  return checks.map((c, i) => {
    const w = checkWords(c, names)
    return (
      <div className="box" key={i}>
        <div className="row row--top">
          <Icon name="alert" size={18} className={c.result === 'fail' ? 'is-bad' : 'is-warn'} />
          <div className="row__text">
            <strong>{w.title}</strong>
            {w.fix ? <p>{w.fix}</p> : null}
            <Details>{c.detail}</Details>
          </div>
        </div>
      </div>
    )
  })
}

/** Left out when the address has no port: its IP is shared, and leads nowhere by itself. */
function Ports({ server }: { server: Server }) {
  const known = server.ports.filter((p) => p.public)
  const named = server.join.kind === 'hostname'
  if (known.length === 0 || (named && !server.join.address?.includes(':'))) return null
  return (
    <Item label="IP and port" hint="Can change">
      {known.map((p) => (
        <div key={`${p.protocol}-${p.public}`}>
          {publicPort(p)} {p.protocol.toUpperCase()}
        </div>
      ))}
    </Item>
  )
}

/** What most hosts never need. Open when something in it is in use. */
function Advanced({ server, configFile }: { server: Server; configFile: string }) {
  const [open] = useState(() => server.ports.some((p) => p.proxy_protocol !== 'off'))
  return (
    <details className="fold" open={open}>
      <summary>
        Advanced
        <Icon name="chevron-down" size={16} />
      </summary>
      <ProxyProtocol server={server} configFile={configFile} />
      <Item label="Server ping">{server.local_ping_ms !== null ? ping(server.local_ping_ms) : 'Unknown'}</Item>
    </details>
  )
}
