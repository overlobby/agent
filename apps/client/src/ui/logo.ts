// The logo, as shapes: an O that is the lobby, and a square joining it.

/** The O, open where the square comes in. In a 64 by 64 box, as JOINING is. */
export const LOBBY =
  'M35 8V17A12 12 0 0 0 36.68 23.13A5.5 5.5 0 0 0 35.5 23H20.5A5.5 5.5 0 0 0 15 28.5V43.5A5.5 5.5 0 0 0 20.5 49H35.5A5.5 5.5 0 0 0 41 43.5V28.5A5.5 5.5 0 0 0 40.87 27.32A12 12 0 0 0 47 29H56V43.5A20.5 20.5 0 0 1 35.5 64H20.5A20.5 20.5 0 0 1 0 43.5V28.5A20.5 20.5 0 0 1 20.5 8Z'
/** The square that joins. */
export const JOINING = { x: 40, y: 0, width: 24, height: 24, rx: 7.5 }

/** Places the mark in a tile of 64 by 64 with corners of TILE_RADIUS. */
export const IN_TILE = 'translate(10.5 10.5) scale(0.67)'
export const TILE_RADIUS = 15
