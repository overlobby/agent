export type PingQuality = 'good' | 'ok' | 'bad' | 'unknown'

/** Below 60 ms is good, below 120 is OK, else slow. */
export function pingQuality(ms: number | null | undefined): PingQuality {
  if (ms == null || !Number.isFinite(ms)) return 'unknown'
  return ms < 60 ? 'good' : ms < 120 ? 'ok' : 'bad'
}

/** How much packet loss (percent) matters to a player. */
export function lossQuality(percent: number | null | undefined): PingQuality {
  if (percent == null || !Number.isFinite(percent)) return 'unknown'
  return percent < 1 ? 'good' : percent < 5 ? 'ok' : 'bad'
}

/** "0.4 %", "12 %", "0 %". */
export function formatPercent(n: number) {
  return `${n > 0 && n < 10 ? n.toFixed(1) : Math.round(n)} %`
}

const QUALITY_WORD = { good: 'good', ok: 'ok', bad: 'slow' }
const QUALITY_BARS: Record<PingQuality, number> = { good: 3, ok: 2, bad: 1, unknown: 0 }

/** "18 ms". A real value under half a millisecond is "<1 ms", never a made-up "0 ms". */
export function formatMs(ms: number) {
  if (ms > 0 && ms < 0.5) return '<1 ms'
  return `${Math.round(ms)} ms`
}

function Bars({ quality }: { quality: PingQuality }) {
  const lit = QUALITY_BARS[quality]
  return (
    <svg className="ui-pingb__bars" viewBox="0 0 14 12" width="14" height="12" aria-hidden="true">
      {[0, 1, 2].map((i) => (
        <rect
          key={i}
          x={i * 5}
          y={8 - i * 4}
          width="4"
          height={4 + i * 4}
          rx="1"
          className={i < lit ? 'is-lit' : quality === 'unknown' ? 'is-dashed' : 'is-off'}
        />
      ))}
    </svg>
  )
}

/**
 * A latency value; without `ms` we have no measurement. `label` says for screen
 * readers whose it is. Never colour alone: the bars (3 good, 2 OK, 1 slow, none
 * unknown) and the word carry it too. Tabular numerals so columns line up.
 */
export function PingBadge({ ms, label }: { ms: number | null | undefined; label: string }) {
  const q = pingQuality(ms)
  return (
    <span className={`ui-pingb ui-pingb--${q}`}>
      <span className="ui-visually-hidden">{label}: </span>
      <Bars quality={q} />
      <span className="ui-pingb__value ui-num">{ms != null && Number.isFinite(ms) ? formatMs(ms) : 'Unknown'}</span>
      {q !== 'unknown' && <span className="ui-visually-hidden">, {QUALITY_WORD[q]}</span>}
    </span>
  )
}
