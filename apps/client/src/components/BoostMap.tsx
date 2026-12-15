import { useMemo } from 'react'
import { Icon, type IconName } from '../ui/index.ts'
import { curve, fit, landPath, overlaps, project, type Box, type MapView, type Point } from '../ui/map/index.ts'
import type { Boost, BoostWay } from '../api/types.ts'
import { placeAt, placeName } from '../places.ts'
import { ping } from '../words.ts'

const W = 800
const H = 400
/** No location to show: the whole world. */
const WORLD: MapView = { scale: 128, lon: 8, lat: 30, x: W / 2, y: H / 2 + 20 }
const MAX_SCALE = 2300
/** Dots closer than this are moved apart. */
const GAP = 74
const CARD_W = 138
const YOU: Point = { x: 24 + CARD_W, y: 262 }
const GAME: Point = { x: W - 24 - CARD_W, y: 262 }

/**
 * The way the open game takes, from this computer to the game, and the one it
 * would have taken; with no game open, our locations and how far they are.
 * Only a picture: the screen says the same in words.
 */
export function BoostMap({ boost }: { boost: Boost }) {
  const m = boost.state === 'on' && boost.on ? (boost.location && boost.way ? route(boost.location, boost.way) : locations(boost.places)) : { view: WORLD }
  const { scale, lon, lat, x, y } = m.view ?? { scale: 0, lon: 0, lat: 0, x: 0, y: 0 }
  const land = useMemo(() => (scale ? landPath({ scale, lon, lat, x, y }, W, H) : ''), [scale, lon, lat, x, y])
  return (
    <svg className={boost.state === 'on' && boost.on ? 'bmap' : 'bmap is-off'} viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="xMidYMax slice" aria-hidden="true">
      <path className="bmap__land" d={land} />
      {m.lines?.map((l) => (
        <g key={l.id} className={l.usual ? 'bmap__leg is-usual' : 'bmap__leg'}>
          {l.usual ? null : <path className="bmap__glow" d={l.d} />}
          <path d={l.d} />
          {l.usual ? null : <path className="bmap__flow" d={l.d} pathLength={100} />}
        </g>
      ))}
      {m.stops?.map((s) => (
        <g key={s.name} className={`bmap__stop is-${s.kind}`} transform={`translate(${s.x} ${s.y})`}>
          {s.kind === 'on' ? <circle className="bmap__halo" r={17} /> : null}
          <circle r={s.kind === 'on' ? 8 : 5.5} />
          {s.label ? (
            <g transform={`translate(0 ${s.label === 'above' ? -40 : 34})`} textAnchor="middle">
              <text>{placeName(s.name)}</text>
              <text className="is-note" y={17}>
                {s.note}
              </text>
            </g>
          ) : null}
        </g>
      ))}
      {m.lines?.map((l) =>
        l.tag ? (
          <g key={l.id} className="bmap__tag" transform={`translate(${l.tag.x} ${l.tag.y})`}>
            <rect x={-29} y={-12} width={58} height={24} rx={12} />
            <text textAnchor="middle" y={4.5}>
              {l.tag.text}
            </text>
          </g>
        ) : null,
      )}
      {m.lines ? (
        <>
          <End at={{ x: YOU.x - CARD_W, y: YOU.y }} icon="computer" name="You" />
          <End at={GAME} icon="gamepad" name="The game" />
        </>
      ) : null}
    </svg>
  )
}

/** Where the way starts and ends: we don't know where that is on the map. */
function End({ at, icon, name }: { at: Point; icon: IconName; name: string }) {
  return (
    <g className="bmap__end" transform={`translate(${at.x} ${at.y - 23})`}>
      <rect width={CARD_W} height={46} rx={10} />
      <Icon name={icon} size={20} x={14} y={13} />
      <text x={44} y={28}>
        {name}
      </text>
    </g>
  )
}

interface Stop extends Point {
  name: string
  kind: 'on' | 'usual' | 'idle'
  note: string
  label: 'above' | 'below' | null
}
interface Line {
  id: string
  d: string
  usual?: boolean
  tag?: (Point & { text: string }) | null
}
interface Picture {
  view: MapView | null
  stops?: Stop[]
  lines?: Line[]
}

const onMap = (name: string) => {
  const at = placeAt(name)
  return at ? [{ name, ...at }] : []
}

function route(entry: string, way: BoostWay): Picture {
  const home = way.home ?? entry
  const usual = way.usual ?? entry
  const names = [...new Set([entry, home, usual])]
  const known = names.flatMap(onMap)
  const view = known.length ? fit(known, { left: 270, right: 530, top: 185, bottom: 310 }, MAX_SCALE) : null
  const spots = new Map<string, Point>()
  for (const [i, name] of names.entries()) {
    const at = known.find((k) => k.name === name)
    // One we can't place still needs its stop.
    const p = at && view ? project(view, at.lon, at.lat) : { x: 330 + i * 80, y: 230 + i * 30 }
    for (const o of spots.values()) {
      const far = Math.hypot(p.x - o.x, p.y - o.y)
      if (far >= GAP) continue
      const [ux, uy] = far < 1 ? [0, 1] : [(p.x - o.x) / far, (p.y - o.y) / far]
      p.x = o.x + ux * GAP
      p.y = o.y + uy * GAP
    }
    spots.set(name, p)
  }
  const at = (name: string) => spots.get(name)!
  // The way not taken has its name on its own side of the one taken.
  const usualUp = usual === entry || at(usual).y <= at(entry).y
  const label = (name: string): Stop['label'] => {
    if (names.length === 1) return 'below'
    if (name === entry) return usualUp ? 'below' : 'above'
    if (name !== home) return usualUp ? 'above' : 'below'
    const taken = names.filter((n) => n !== home && label(n) === 'above').map(at)
    return taken.some((p) => Math.abs(p.x - at(home).x) < 120 && Math.abs(p.y - at(home).y) < 40) ? 'below' : 'above'
  }
  const stops = names.map((name): Stop => ({
    name,
    ...at(name),
    kind: name === entry || name === home ? 'on' : 'usual',
    note: name === entry ? 'You join here' : name === home ? 'Nearest the game' : 'Without boost',
    label: label(name),
  }))

  const leg = (id: string, a: Point, b: Point, ms: number | null, bow = 0.12): Line => {
    const c = curve(a, b, bow)
    // A short line has no room for its number.
    return { id, d: c.d, tag: ms === null || Math.hypot(a.x - b.x, a.y - b.y) < 110 ? null : { ...c.at(0.5), text: ping(ms) } }
  }
  const lines: Line[] = []
  if (usual !== entry) {
    lines.push({ id: 'usual', d: curve(YOU, at(usual), 0.12).d, usual: true })
    if (usual !== home) lines.push({ id: 'usual-home', d: curve(at(usual), at(home), 0.2).d, usual: true })
  }
  lines.push(leg('you', YOU, at(entry), way.history.ping_ms.at(-1) ?? null, -0.12))
  if (home !== entry) lines.push(leg('between', at(entry), at(home), way.between_ms, -0.12))
  lines.push(leg('game', at(home), GAME, way.host_ms))
  return { view, stops, lines }
}

/** The closest get their names, as many as there is room for. */
function locations(places: NonNullable<Boost['places']>): Picture {
  const known = places.flatMap((p) => onMap(p.name).map((k) => ({ ...k, ms: p.ping_ms }))).sort((a, b) => (a.ms ?? 1e9) - (b.ms ?? 1e9))
  if (known.length === 0) return { view: WORLD }
  const view = fit(known, { left: 90, right: W - 90, top: 150, bottom: H - 70 }, 1500)
  const spots = known.map((k) => ({ ...k, ...project(view, k.lon, k.lat) }))
  const taken: Box[] = [{ x: 0, y: 0, w: 420, h: 100 }, ...spots.map((s) => ({ x: s.x - 7, y: s.y - 7, w: 14, h: 14 }))]
  const stops = spots.map((s, i): Stop => {
    const w = Math.max(placeName(s.name).length * 8.5, 50)
    const label = (i === 0 ? (['above'] as const) : (['below', 'above'] as const)).find((l) => {
      const box = { x: s.x - w / 2, y: s.y + (l === 'below' ? 19 : -55), w, h: 36 }
      // The closest always gets its name.
      if (i > 0 && taken.some((t) => overlaps(t, box))) return false
      taken.push(box)
      return true
    })
    return { name: s.name, x: s.x, y: s.y, kind: i === 0 && s.ms !== null ? 'on' : 'idle', note: s.ms === null ? 'No answer' : ping(s.ms), label: label ?? null }
  })
  return { view, stops }
}
