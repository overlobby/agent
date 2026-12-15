import { pingQuality } from '../ui/index.ts'
import type { Location, LocationHistory } from '../api/types.ts'
import { backupLossTone, lossTone, mbps, percent, ping, trendWords } from '../words.ts'
import { Trend } from './Trend.tsx'

const POINTS = 120
/** Filled up on the left, so that the line grows from the right until there are ten minutes. Never more than a day of 1-second steps. */
export const tenMinutes = (v: (number | null)[], points: number) => [...Array<null>(Number.isFinite(points) ? Math.min(86_400, Math.max(0, points - v.length)) : 0).fill(null), ...v]

/** Traffic, what gets lost, and the ping, which lines up with the others'. Without a link there is only a ping. */
export function Measures({ l, h }: { l: Location; h: LocationHistory | null }) {
  const lost = h?.loss_percent.at(-1) ?? null
  const traffic = (h?.up_bps ?? []).map((up, i) => {
    const down = h?.down_bps[i] ?? null
    return up === null || down === null ? null : up + down
  })
  const now = traffic.at(-1) ?? null
  return (
    <dl className="measures">
      <Measure name="Traffic" value={now === null ? 'Unknown' : mbps(now)} values={traffic} say={mbps} minSpan={200_000} fromZero />
      <Measure name="Packet loss" value={lost === null ? 'Unknown' : percent(lost)} tone={l.in_use ? lossTone(lost) : backupLossTone(lost)} values={h?.loss_percent ?? []} say={percent} minSpan={5} fromZero />
      <Measure name="Ping" value={l.ping_ms === null ? 'Unknown' : ping(l.ping_ms)} tone={pingQuality(l.ping_ms)} values={h?.ping_ms ?? []} say={ping} minSpan={40} />
    </dl>
  )
}

/** A number in its colour: green, yellow or red. Traffic has none. `points`: how many make ten minutes. */
export function Measure({ name, value, tone, values = [], say = String, points = POINTS, minSpan = 1, fromZero }: { name: string; value: string; tone?: string; values?: (number | null)[]; say?: (n: number) => string; points?: number; minSpan?: number; fromZero?: boolean }) {
  return (
    <div className={tone === 'good' ? 'measure is-ok' : tone === 'ok' ? 'measure is-warn' : tone === 'bad' ? 'measure is-bad' : 'measure'}>
      <dt>{name}</dt>
      <dd>{value}</dd>
      {values.filter((v) => v !== null).length > 1 ? (
        <dd>
          <Trend values={tenMinutes(values, points)} label={`${name}, last 10 minutes: ${trendWords(values, say)}.`} minSpan={minSpan} fromZero={fromZero} />
        </dd>
      ) : null}
    </div>
  )
}
