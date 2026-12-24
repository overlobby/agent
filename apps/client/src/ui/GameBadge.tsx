import type { CSSProperties } from 'react'
import { gameIdentity } from './game.ts'
import { TILES } from './tiles.ts'

/**
 * The game's tile: a small isometric scene drawn for this system, on the
 * game's colour. A game without one gets its first letter. It is decoration:
 * the game's name always stands next to it. `game` is the profile's id.
 */
export function GameBadge({ game, name }: { game: string | null | undefined; name: string }) {
  const drawing = game && Object.hasOwn(TILES, game) ? TILES[game]! : null
  return (
    <span className="ui-game-wrap" aria-hidden>
      <span className="ui-game" style={gameAuraStyle(game)}>
        {drawing ? (
          // Our own generated drawing (tiles.ts), never text from outside.
          <svg viewBox="0 0 48 48" focusable="false" dangerouslySetInnerHTML={{ __html: drawing }} />
        ) : (
          <span className="ui-game__mono">{name.trim().charAt(0).toUpperCase() || '?'}</span>
        )}
      </span>
    </span>
  )
}

/** Inline style that gives a container the game's colours, as --game-from and --game-to. */
export function gameAuraStyle(game: string | null | undefined): CSSProperties {
  const id = gameIdentity(game)
  return { '--game-from': id.from, '--game-to': id.to } as CSSProperties
}
