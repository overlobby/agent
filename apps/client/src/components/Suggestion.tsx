import { useState } from 'react'
import type { Games, KnownGame, Server } from '../api/types.ts'
import { notAdded } from '../words.ts'
import { Button, Notice } from './bits.tsx'
import { AddOnWebsite } from './NoGames.tsx'

const HIDDEN = 'overlobby.hidden-suggestions'

function readHidden(): string[] {
  try {
    const v: unknown = JSON.parse(localStorage.getItem(HIDDEN) ?? '[]')
    return Array.isArray(v) ? v.filter((x) => typeof x === 'string') : []
  } catch {
    return []
  }
}

export interface Suggested {
  game: KnownGame
  add: string
  hide: () => void
}

/** A game that looks like it runs here but isn't added: one at a time, until the host hides it. */
export function useSuggestion(servers: Server[] | undefined, games: Games | undefined, add: string | null): Suggested | null {
  const [hidden, setHidden] = useState(readHidden)
  const game = servers && notAdded(games?.games ?? [], servers).find((g) => !hidden.includes(g.profile))
  if (!game || !add) return null
  const hide = () => {
    const next = [...hidden, game.profile]
    setHidden(next)
    try {
      localStorage.setItem(HIDDEN, JSON.stringify(next))
    } catch {
      // Hidden until the window closes, then.
    }
  }
  return { game, add, hide }
}

/** `first`: there is no game yet, so adding this one is the thing to do. */
export function Suggestion({ of: { game, add, hide }, first = false }: { of: Suggested; first?: boolean }) {
  return (
    <Notice
      tone="plain"
      icon="gamepad"
      title={`${game.name} looks like it’s running`}
      action={
        <div className="notice__actions">
          <Button look="quiet" onClick={hide} aria-label={`Hide ${game.name}`}>
            Hide
          </Button>
          <AddOnWebsite href={`${add}?game=${encodeURIComponent(game.profile)}`} game={game.name} primary={first} />
        </div>
      }
    >
      Add it so players can join.
    </Notice>
  )
}
