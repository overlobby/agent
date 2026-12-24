import { CELL, ROWS, TOP } from './land.ts'

// The dotted map of the world behind a route. Imported on its own
// (ui/map/index.ts), because the land is 30 kB.

/** Mercator: `scale` units per radian, with (lon, lat) at the point (x, y). */
export interface MapView {
  scale: number
  lon: number
  lat: number
  x: number
  y: number
}
export type Point = { x: number; y: number }
export type Place = { lon: number; lat: number }
export type Box = { x: number; y: number; w: number; h: number }

export const overlaps = (a: Box, b: Box) => a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h

const rad = (deg: number) => (deg * Math.PI) / 180
const mercY = (lat: number) => Math.log(Math.tan(Math.PI / 4 + rad(Math.max(-84, Math.min(84, lat))) / 2))
const unmercY = (m: number) => (2 * Math.atan(Math.exp(m)) - Math.PI / 2) * (180 / Math.PI)

export function project(v: MapView, lon: number, lat: number): Point {
  return { x: v.x + rad(lon - v.lon) * v.scale, y: v.y - (mercY(lat) - mercY(v.lat)) * v.scale }
}
export function unproject(v: MapView, x: number, y: number): Place {
  return { lon: v.lon + ((x - v.x) / v.scale) * (180 / Math.PI), lat: unmercY(mercY(v.lat) - (y - v.y) / v.scale) }
}

/** The zoom that shows every place inside the frame, as close as it goes. */
export function fit(places: Place[], frame: { left: number; right: number; top: number; bottom: number }, maxScale: number): MapView {
  const lons = places.map((p) => p.lon)
  const ys = places.map((p) => mercY(p.lat))
  const [w, e, s, n] = [Math.min(...lons), Math.max(...lons), Math.min(...ys), Math.max(...ys)]
  const scale = Math.min(maxScale, (frame.right - frame.left) / Math.max(rad(e - w), 1e-6), (frame.bottom - frame.top) / Math.max(n - s, 1e-6))
  return { scale, lon: (w + e) / 2, lat: unmercY((s + n) / 2), x: (frame.left + frame.right) / 2, y: (frame.top + frame.bottom) / 2 }
}

/** A curve between two points that bows up, or down. */
export function curve(a: Point, b: Point, bow: number) {
  const c = { x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 - Math.hypot(b.x - a.x, b.y - a.y) * bow }
  const n = (v: number) => v.toFixed(1)
  return {
    d: `M${n(a.x)} ${n(a.y)}Q${n(c.x)} ${n(c.y)} ${n(b.x)} ${n(b.y)}`,
    at: (t: number): Point => ({
      x: (1 - t) ** 2 * a.x + 2 * t * (1 - t) * c.x + t ** 2 * b.x,
      y: (1 - t) ** 2 * a.y + 2 * t * (1 - t) * c.y + t ** 2 * b.y,
    }),
  }
}

/** How far apart the land dots are. */
const STEP = 8
const COLS = Math.round(360 / CELL)

/** One row of the world: the columns where water turns to land and back. */
let world: number[][] | undefined
function isLand(lon: number, lat: number): boolean {
  world ??= ROWS.split(',').map((row) => {
    let at = 0
    return row ? row.split(' ').map((n) => (at += parseInt(n, 36))) : []
  })
  const row = world[Math.floor((TOP - lat) / CELL)]
  if (!row) return false
  const col = (((Math.floor((lon + 180) / CELL) % COLS) + COLS) % COLS) + 0.5
  let land = false
  for (const edge of row) {
    if (edge > col) break
    land = !land
  }
  return land
}

/** The land as dots, in one path: draw it with a round line cap. */
export function landPath(view: MapView, width: number, height: number): string {
  let d = ''
  for (let row = 0, y = STEP / 2; y < height; row++, y += STEP) {
    for (let x = row % 2 ? STEP / 2 : STEP; x < width; x += STEP) {
      const at = unproject(view, x, y)
      if (isLand(at.lon, at.lat)) d += `M${x} ${y}h0`
    }
  }
  return d
}
