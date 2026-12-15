import { cx } from './cx.ts'
import { Icon } from './Icon.tsx'

export type PingQuality = 'good' | 'ok' | 'bad' | 'unknown'

/** Game-ping thresholds in ms: below `good` is good, below `ok` is OK, else slow. */
export interface PingThresholds {
  good: number
  ok: number
}
export const DEFAULT_PING_THRESHOLDS: PingThresholds = { good: 60, ok: 120 }

export function pingQuality(ms: number | null | undefined, t: PingThresholds = DEFAULT_PING_THRESHOLDS): PingQuality {
  if (ms == null || !Number.isFinite(ms)) return 'unknown'
  if (ms < t.good) return 'good'
  if (ms < t.ok) return 'ok'
  return 'bad'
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

const QUALITY_WORD: Record<PingQuality, string> = { good: 'Good', ok: 'OK', bad: 'Slow', unknown: 'Unknown' }
const QUALITY_BARS: Record<PingQuality, number> = { good: 3, ok: 2, bad: 1, unknown: 0 }

/** "18 ms". A real value under half a millisecond is "<1 ms", never a made-up "0 ms". */
export function formatMs(ms: number) {
  if (ms > 0 && ms < 0.5) return '<1 ms'
  return `${Math.round(ms)} ms`
}

function Bars({ quality, stale }: { quality: PingQuality; stale?: boolean }) {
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
          className={i < lit ? 'is-lit' : quality === 'unknown' || stale ? 'is-dashed' : 'is-off'}
        />
      ))}
    </svg>
  )
}

export interface PingBadgeProps {
  /** Milliseconds. null/undefined = unknown (we have no measurement). */
  ms?: number | null
  /** The number is old: show it, marked, with `staleText` ("Measured 3 min ago"). */
  stale?: boolean
  staleText?: string
  /** Force a quality (e.g. the API already classified it). Default: from thresholds. */
  quality?: PingQuality
  thresholds?: PingThresholds
  /** Show the quality word ("Good") after the number. Always present for screen readers. */
  showWord?: boolean
  /** Prefix for screen readers, e.g. "Your ping". */
  label?: string
  size?: 'sm' | 'md'
  className?: string
}

/**
 * A latency value. Never colour alone: the bars (3 good, 2 OK, 1 slow, none
 * unknown) and the word carry it too. Tabular numerals so columns line up.
 */
export function PingBadge({ ms, stale, staleText, quality, thresholds, showWord, label, size = 'md', className }: PingBadgeProps) {
  const q = quality ?? pingQuality(ms, thresholds)
  const known = ms != null && Number.isFinite(ms)
  const word = QUALITY_WORD[q]
  return (
    <span className={cx('ui-pingb', `ui-pingb--${q}`, stale && 'is-stale', size === 'sm' && 'ui-pingb--sm', className)} title={stale ? staleText : undefined}>
      {label && <span className="ui-visually-hidden">{label}: </span>}
      <Bars quality={q} stale={stale} />
      <span className="ui-pingb__value ui-num">{known ? formatMs(ms) : 'Unknown'}</span>
      {known && (showWord ? <span className="ui-pingb__word">{word}</span> : <span className="ui-visually-hidden">, {word.toLowerCase()}</span>)}
      {stale && (
        <>
          <Icon name="clock" size={14} />
          <span className="ui-visually-hidden">, {staleText ?? 'not live'}</span>
        </>
      )}
    </span>
  )
}

export function sparklineSummary(values: (number | null)[], unit = 'ms') {
  const known = values.filter((v): v is number => v != null && Number.isFinite(v))
  if (!known.length) return 'no readings yet'
  const lo = Math.round(Math.min(...known))
  const hi = Math.round(Math.max(...known))
  const last = values[values.length - 1]
  const parts = [`lowest ${lo} ${unit}`, `highest ${hi} ${unit}`, last != null ? `latest ${Math.round(last)} ${unit}` : 'no latest reading']
  const missing = values.length - known.length
  if (missing) parts.push(`${missing} of ${values.length} readings missing`)
  return parts.join(', ')
}
