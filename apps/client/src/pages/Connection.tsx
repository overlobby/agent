import { useState } from 'react'
import { Icon, type IconName } from '../ui/index.ts'
import { useConnections, useDoctor, useEvents, useServers, useStatus } from '../api/queries.ts'
import type { Check, EventLevel, Location } from '../api/types.ts'
import { Button, Details, DidNotLoad, Notice, Spinner, useNow } from '../components/bits.tsx'
import { ChosenLocations, ModeSwitch, useLocationChoice } from '../components/ChosenLocations.tsx'
import { Place } from '../components/Place.tsx'
import { Group, Screen } from '../components/Shell.tsx'
import { ago, checkWords, eventText, headline, isProblem, serverName, switchingSoon } from '../words.ts'

/** Which location is in use, what is wrong, what happened. */
export function Connection() {
  return (
    <Screen title="Connection">
      <Locations />
      <Problems />
      <Activity />
    </Screen>
  )
}

const rank = (l: Location) => (l.in_use ? 0 : l.state === 'connected' ? 1 : 2)

/**
 * The one in use and its backup; the rest, closest first, behind "Show all".
 * Those without a ping are left out: the host app tries them in turn, so they
 * would come and go every few seconds.
 *
 * While nothing is connected there is one steady message instead.
 */
function Locations() {
  const status = useStatus().data
  const c = useConnections()
  const picked = useLocationChoice(c.data)
  const [all, setAll] = useState(false)
  if (c.isError) return <DidNotLoad />
  if (status && status.state !== 'online') {
    const h = headline(status)
    return (
      <div role="status">
        <Notice tone={h.status === 'offline' ? 'bad' : h.status === 'checking' ? 'plain' : 'warn'} icon={h.status === 'checking' ? undefined : 'alert'} title={h.title}>
          {h.body}
        </Notice>
      </div>
    )
  }
  const list = (c.data?.locations ?? [])
    .filter((l) => l.in_use || l.state === 'connected' || l.ping_ms !== null)
    .sort((a, b) => rank(a) - rank(b) || (a.ping_ms ?? 1e9) - (b.ping_ms ?? 1e9))
  const linked = list.filter((l) => rank(l) < 2)
  const used = list.find((l) => l.in_use)
  const { choice } = picked
  return (
    <Group title="Locations" plain={choice?.automatic === false} aside={choice && list.length > 0 ? <ModeSwitch {...picked} /> : null}>
      {list.length === 0 ? (
        <Wait>Loading your connection…</Wait>
      ) : choice?.automatic === false ? (
        <ChosenLocations {...picked} choice={choice} />
      ) : (
        <>
          <ul>
            {(all ? list : linked).map((l) => (
              <Place key={`${l.id ?? ''}-${l.name}`} l={l} soon={switchingSoon(l, used)} />
            ))}
          </ul>
          {list.length > linked.length ? (
            <div className="places__more">
              <Button look="quiet" aria-expanded={all} onClick={() => setAll(!all)}>
                {all ? 'Show less' : 'Show all'}
              </Button>
            </div>
          ) : null}
        </>
      )}
    </Group>
  )
}

function Problems() {
  const d = useDoctor()
  const servers = useServers()
  // The checks only look at this computer, so they can be fine while we are offline.
  const offline = useStatus().data?.state === 'offline'
  const names = new Map((servers.data ?? []).map((s) => [s.id, serverName(s)]))
  const problems = (d.data?.checks ?? []).filter(isProblem)
  const again = (
    <Button look="quiet" onClick={() => void d.refetch()} disabled={d.isFetching}>
      {d.isFetching ? 'Checking…' : 'Check again'}
    </Button>
  )
  return (
    <Group title="Problems" aside={again}>
      {d.isPending ? (
        <Wait>Checking this computer…</Wait>
      ) : d.isError ? (
        <DidNotLoad />
      ) : problems.length === 0 ? (
        <div className="row">
          <Icon name="check-circle" size={18} className="is-ok" />
          <div className="row__text">{offline ? 'No problems found on this computer' : 'No problems found'}</div>
        </div>
      ) : (
        <ul>
          {problems.map((c, i) => (
            <Problem key={`${c.name}-${c.tunnel_id ?? ''}-${i}`} c={c} names={names} />
          ))}
        </ul>
      )}
    </Group>
  )
}

function Problem({ c, names }: { c: Check; names: ReadonlyMap<string, string> }) {
  const w = checkWords(c, names)
  return (
    <li className="row row--top">
      <Icon name={c.result === 'fail' ? 'x-circle' : 'alert'} size={18} className={c.result === 'fail' ? 'is-bad' : 'is-warn'} />
      <div className="row__text">
        <strong>{w.title}</strong>
        {w.fix ? <p>{w.fix}</p> : null}
        {c.detail ? <Details>{c.detail}</Details> : null}
      </div>
    </li>
  )
}

const ICON: Record<EventLevel, IconName> = { info: 'info', good: 'check-circle', warning: 'alert', problem: 'x-circle' }
const TONE: Record<EventLevel, string> = { info: 'is-info', good: 'is-ok', warning: 'is-warn', problem: 'is-bad' }
const SHORT = 4

function Activity() {
  const ev = useEvents()
  const now = useNow()
  const [all, setAll] = useState(false)
  const list = [...(ev.data?.events ?? [])].reverse()
  return (
    <Group
      title="Recent activity"
      aside={
        list.length > SHORT ? (
          <Button look="quiet" aria-expanded={all} onClick={() => setAll(!all)}>
            {all ? 'Show less' : 'Show all'}
          </Button>
        ) : null
      }
    >
      {ev.isError ? (
        <DidNotLoad />
      ) : ev.isPending ? (
        <Wait>Loading activity…</Wait>
      ) : list.length === 0 ? (
        <div className="row row--muted">Nothing yet</div>
      ) : (
        <ol>
          {(all ? list : list.slice(0, SHORT)).map((e) => (
            <li key={e.seq} className="row row--slim">
              <Icon name={ICON[e.level] ?? 'info'} size={16} className={TONE[e.level] ?? 'is-info'} />
              <span className="row__text">{eventText(e)}</span>
              <time className="row__value" dateTime={new Date(e.at_unix_ms).toISOString()} title={new Date(e.at_unix_ms).toLocaleString()}>
                {ago(Math.max(0, (now - e.at_unix_ms) / 1000))}
              </time>
            </li>
          ))}
        </ol>
      )}
    </Group>
  )
}

function Wait({ children }: { children: string }) {
  return (
    <div className="row row--muted loading" role="status">
      <Spinner />
      {children}
    </div>
  )
}
