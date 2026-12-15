import { useState } from 'react'
import { Icon } from '../ui/index.ts'
import { usePlayerHistory } from '../api/queries.ts'
import { dayAndTime, duration } from '../words.ts'
import { Button, Copy, DidNotLoad, useNow } from './bits.tsx'
import { Group } from './Shell.tsx'

const FIRST = 8
const MORE = 50
/** The most the host app gives at once. */
const MOST = 200

/** Who played in the last days, by IP: games don't tell us names. The website bans them. */
export function PlayerHistory({ id }: { id: string }) {
  const [limit, setLimit] = useState(FIRST)
  const q = usePlayerHistory(id, limit)
  const history = q.data
  const now = useNow()
  // Not known is not "nobody".
  if (!history && q.isError) {
    return (
      <Group title="Recent players">
        <DidNotLoad />
      </Group>
    )
  }
  if (!history || history.total === 0) return null
  // Fewer than asked for (not the last answer, still shown while the next comes): the host app gives no more.
  const capped = limit >= MOST || (!q.isPlaceholderData && history.visits.length < limit)
  const more = history.total > history.visits.length && !capped
  return (
    <Group title="Recent players" aside={<span className="group__note">Last {history.days} days</span>}>
      <ul className="visits" aria-label="Recent players">
        {history.visits.map((v) => (
          <li className="visit" key={`${v.ip} ${v.from_unix_s}`}>
            <Copy value={v.ip} label={`Copy ${v.ip}`} />
            <span className="visit__when">{dayAndTime(v.from_unix_s * 1000, now)}</span>
            <span className="visit__long">{v.playing ? 'Playing now' : duration(v.to_unix_s - v.from_unix_s)}</span>
            {v.banned ? <span className="visit__end">Banned</span> : null}
          </li>
        ))}
      </ul>
      {more ? (
        <Button look="quiet" className="visits__more" onClick={() => setLimit((l) => Math.min(l + MORE, MOST))}>
          Show more
          <Icon name="chevron-down" size={16} />
        </Button>
      ) : null}
    </Group>
  )
}
