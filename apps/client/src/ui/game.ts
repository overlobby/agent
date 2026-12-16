/*
 * Per-game identity: a colour pair behind the game's tile (tiles.ts). The
 * tiles evoke a game's world with simple geometry (blocks, machines, a tree);
 * they never reproduce a game's logo, artwork, font or textures. A game
 * without an entry gets a monogram tile in a colour chosen from its id, so any
 * new profile looks deliberate on day one.
 *
 * Profile ids are the ones in crates/profiles (minecraft-java, …).
 */

export interface GameIdentity {
  /** The tile's colours. */
  from: string
  to: string
  /** Short edition label shown beside the name when two games share a family. */
  edition: string | null
}

const KNOWN: Record<string, GameIdentity> = {
  'minecraft-java': { from: '#4fd06a', to: '#16602f', edition: 'Java' },
  'minecraft-bedrock': { from: '#4cc3d6', to: '#165369', edition: 'Bedrock' },
  terraria: { from: '#6aa8ff', to: '#2340b3', edition: null },
  factorio: { from: '#ffa04a', to: '#a6401a', edition: null },
  'generic-tcp': { from: '#a3abcf', to: '#3d4366', edition: 'TCP' },
  'generic-tcp-udp': { from: '#8fc7ee', to: '#2b5580', edition: 'TCP + UDP' },
  'generic-udp': { from: '#c7a4ff', to: '#5833b8', edition: 'UDP' },
}

/** Monogram colours for games without their own identity. */
const FALLBACK: [string, string][] = [
  ['#ff7eb6', '#a3245f'],
  ['#ffd166', '#9c5f00'],
  ['#5eead4', '#0f6b62'],
  ['#93c5fd', '#1e4fb0'],
  ['#f0abfc', '#86198f'],
  ['#fca5a5', '#9b1c1c'],
]

function hash(s: string): number {
  let h = 0
  for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) >>> 0
  return h
}

export function gameIdentity(gameId: string | null | undefined): GameIdentity {
  if (gameId && KNOWN[gameId]) return KNOWN[gameId]
  const [from, to] = FALLBACK[hash(gameId ?? '') % FALLBACK.length]!
  return { from, to, edition: null }
}
