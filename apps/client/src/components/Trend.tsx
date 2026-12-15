const W = 100
const H = 32

/**
 * Readings over time, oldest first, as wide as its column; null is drawn as a
 * gap. The picture only repeats what `label` says in words.
 *
 * @param minSpan The least the height stands for, so a steady line looks steady.
 * @param fromZero The bottom is zero; otherwise the line sits in the middle.
 */
export function Trend({ values, label, minSpan, fromZero = false }: { values: (number | null)[]; label: string; minSpan: number; fromZero?: boolean }) {
  const known = values.filter((v): v is number => v !== null)
  const lo = fromZero ? 0 : Math.min(...known)
  const hi = Math.max(...known)
  const span = Math.max(hi - lo, minSpan)
  const floor = fromZero ? 0 : (lo + hi) / 2 - span / 2
  return (
    <svg className="trend" viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" role="img" aria-label={label}>
      {runs(values, floor, span).map((pts, i) => {
        const line = pts.map(([x, y]) => `${x.toFixed(1)},${y.toFixed(1)}`).join(' L')
        return (
          <g key={i}>
            <path className="trend__fill" d={`M${pts[0]![0].toFixed(1)},${H} L${line} L${pts.at(-1)![0].toFixed(1)},${H} Z`} />
            <path className="trend__line" d={`M${line}`} />
          </g>
        )
      })}
    </svg>
  )
}

type Point = [x: number, y: number]

/** The stretches between gaps, as points in the picture. */
function runs(values: (number | null)[], floor: number, span: number): Point[][] {
  const out: Point[][] = [[]]
  values.forEach((v, i) => {
    if (v === null) out.push([])
    else out.at(-1)!.push([(i / Math.max(values.length - 1, 1)) * W, 3 + (H - 6) * (1 - (v - floor) / span)])
  })
  return out
    .filter((r) => r.length > 0)
    .map((r) => {
      if (r.length > 1) return r
      // A lone reading between two gaps: a short dash.
      const [x, y] = r[0]!
      return [
        [x - 0.5, y],
        [x + 0.5, y],
      ]
    })
}
