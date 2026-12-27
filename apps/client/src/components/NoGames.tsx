import { Icon } from '../ui/index.ts'
import type { Games } from '../api/types.ts'

/** Also on Overview, where a new host starts. */
export function NoGames({ games, add }: { games: Games | undefined; add: string | null }) {
  return (
    <div className="empty">
      <Icon name="gamepad" size={36} strokeWidth={1.5} />
      <h2>No games yet</h2>
      <p>{games && !add ? 'To add a game, sign in on the website. It shows up here by itself.' : 'Add your game on the website. It shows up here by itself.'}</p>
      {add ? <AddOnWebsite href={add} /> : null}
    </div>
  )
}

/** Adding a game needs the account, so it is on the website. */
export function AddOnWebsite({ href, game, primary = false }: { href: string; game?: string; primary?: boolean }) {
  return (
    <a className={`btn btn--${primary ? 'primary' : 'plain'}`} href={href} target="_blank" rel="noopener noreferrer" aria-label={game ? `Add on website: ${game}` : undefined}>
      Add on website
      <Icon name="external" size={14} />
    </a>
  )
}
