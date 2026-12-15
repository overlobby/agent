import { cx } from './cx.ts'
import { IN_TILE, JOINING, LOBBY, TILE_RADIUS } from './logo.ts'

/** The mark in its tile, for where there is no room for the name (an app icon). */
export function BrandMark({ size = 32, className }: { size?: number; className?: string }) {
  return (
    <svg className={cx('ui-brandmark', className)} width={size} height={size} viewBox="0 0 64 64" aria-hidden="true" focusable="false">
      <rect width="64" height="64" rx={TILE_RADIUS} className="ui-brandmark__tile" />
      <g transform={IN_TILE} className="ui-brandmark__mark">
        <path d={LOBBY} />
        <rect {...JOINING} />
      </g>
    </svg>
  )
}
