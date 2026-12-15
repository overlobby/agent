import type { CSSProperties } from 'react'
import { cx } from './cx.ts'
import { gameIdentity } from './game.ts'
import { TILES } from './tiles.ts'

export interface GameBadgeProps {
  /** Profile id: "minecraft-java". Unknown ids get a monogram tile. */
  game: string | null | undefined
  /** The game's display name (from the profile). Used for the monogram and, with showName, shown. */
  name: string
  size?: 'xs' | 'sm' | 'md' | 'lg' | 'xl'
  showName?: boolean
  /**
   * Purely decorative: hidden from assistive tech and never announced. Use it
   * when text right next to the tile already names the game (a page header
   * eyebrow, a card's game line).
   */
  decorative?: boolean
  className?: string
}

/**
 * The game's tile: a small isometric scene drawn for this system, on the
 * game's colour. A game without one gets its first letter. The tile
 * is decorative; the name is always available as text (shown, or as the
 * accessible name when the tile stands alone).
 */
export function GameBadge({ game, name, size = 'md', showName, decorative, className }: GameBadgeProps) {
  const id = gameIdentity(game)
  const drawing = game && Object.hasOwn(TILES, game) ? TILES[game]! : null
  const tile = (
    <span
      className={cx('ui-game', `ui-game--${size}`)}
      style={{ '--game-from': id.from, '--game-to': id.to } as CSSProperties}
      {...(showName || decorative ? { 'aria-hidden': true } : { role: 'img', 'aria-label': name })}
    >
      {drawing ? (
        // Our own generated drawing (tiles.ts), never text from outside.
        <svg viewBox="0 0 48 48" aria-hidden="true" focusable="false" dangerouslySetInnerHTML={{ __html: drawing }} />
      ) : (
        <span className="ui-game__mono" aria-hidden="true">
          {name.trim().charAt(0).toUpperCase() || '?'}
        </span>
      )}
    </span>
  )
  if (!showName) return <span className={cx('ui-game-wrap', className)} aria-hidden={decorative || undefined}>{tile}</span>
  return (
    <span className={cx('ui-game-wrap', 'ui-game-wrap--named', className)}>
      {tile}
      <span className="ui-game-wrap__name">{name}</span>
    </span>
  )
}

/** Inline style that gives a container the game's colours, as --game-from and --game-to. */
export function gameAuraStyle(game: string | null | undefined): CSSProperties {
  const id = gameIdentity(game)
  return { '--game-from': id.from, '--game-to': id.to } as CSSProperties
}
