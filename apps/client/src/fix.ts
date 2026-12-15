import type { IconName } from './ui/index.ts'
import type { Connections, KnownGame, Server, Status } from './api/types.ts'
import { placeName } from './places.ts'
import { gameName, headline, playing } from './words.ts'

// What stops players from joining a game: one answer, and one thing to do.
// Keep it to a short title, a short line and a button.

export interface Answer {
  tone: 'good' | 'warn' | 'bad' | 'plain'
  /** null: still finding out, shown as a spinner. */
  icon: IconName | null
  title: string
  body?: string
  /** From one to the other: a port, or a location by its name ("ams1"). `from` may not be known. */
  ports?: { from: string | null; to: string }
  places?: { from: string; to: string }
  /** "use_port" goes to `ports.to`; "ask_port" opens the form. */
  action?: 'use_port' | 'ask_port'
  /** More for who wants it, folded. */
  how?: string
}

/** Long enough to read what happened, short enough not to be old news. */
const MOVED_FOR_S = 600

const hostOf = (target: string) => target.slice(0, target.lastIndexOf(':'))
export const portOf = (target: string | null) => target?.slice(target.lastIndexOf(':') + 1) ?? ''

/**
 * The game's usual port, when its server looks like it runs there and not
 * where players are sent. Never one that another game here uses.
 */
export function usualPort(server: Server, games: KnownGame[], servers: Pick<Server, 'id' | 'local_target'>[]): number | null {
  const t = server.local_target
  if (t !== null && !['127.0.0.1', 'localhost'].includes(hostOf(t))) return null
  const g = games.find((x) => x.profile === server.game?.profile)
  if (!g?.port || g.running !== true || portOf(t) === String(g.port)) return null
  if (server.needs_port !== null && server.needs_port !== g.port) return null
  return servers.some((s) => s.id !== server.id && portOf(s.local_target) === String(g.port)) ? null : g.port
}

export interface Facts {
  status: Pick<Status, 'state' | 'update'>
  server: Server
  servers: Server[]
  games: KnownGame[]
  connections: Pick<Connections, 'locations' | 'last_switch'> | undefined
  /** Our website answers this computer; undefined: not known. */
  website: boolean | undefined
}

export function answer({ status, server, servers, games, connections, website }: Facts): Answer {
  if (status.state !== 'online') return notOnline(status, website)
  const game = gameName(server)
  const usual = usualPort(server, games, servers)
  const ports = usual ? { from: portOf(server.local_target) || null, to: String(usual) } : undefined
  switch (server.problem) {
    case null:
      break
    case 'game_server_not_answering':
      if (ports) return { tone: 'bad', icon: 'plug', title: 'Wrong port', ports, action: 'use_port' }
      return { tone: 'bad', icon: 'power', title: 'Start your server', body: `Nothing runs on port ${portOf(server.local_target)}.`, action: 'ask_port' }
    case 'no_local_target':
      if (ports) return { tone: 'bad', icon: 'plug', title: 'Set the port', ports, action: 'use_port' }
      return { tone: 'bad', icon: 'plug', title: 'Set the port', body: 'Which port does your server use?', action: 'ask_port' }
    case 'cannot_resolve':
      return { tone: 'bad', icon: 'search', title: 'Can’t find the computer', body: 'Check its name in the settings file.' }
    case 'no_public_address':
      return { tone: 'bad', icon: 'link', title: 'No address yet', body: 'Check this game on the website.' }
    case 'bedrock_server':
      return {
        tone: 'bad',
        icon: 'shield',
        title: 'This is a Bedrock server',
        body: 'Remove this game. Add it as Minecraft: Bedrock.',
        how: 'Added like this, it would show players your home address. So we don’t let them in.',
      }
    case 'not_connected':
    case 'not_set_up':
      // The games are asked for apart from the status, so for a moment after
      // coming online they may still say so: that is still finding out.
      return { tone: 'plain', icon: null, title: 'Connecting…' }
    default:
      return { tone: 'bad', icon: 'alert', title: 'Something’s wrong', body: 'Look under Connection.' }
  }
  const moved = connections?.last_switch
  const from = moved?.from && connections?.locations.find((l) => l.name === moved.from)
  // Moving to a faster one, or to one the host picked, is no news.
  if (moved?.to && from && moved.ago_s < MOVED_FOR_S && ['connecting', 'waiting', 'no_answer'].includes(from.state)) {
    return { tone: 'warn', icon: 'refresh', title: `${placeName(from.name)} isn’t answering`, body: 'We moved you.', places: { from: from.name, to: moved.to } }
  }
  if (server.server_running === true) return { tone: 'good', icon: 'check', title: 'Players can join', body: playing(server.players_online) ?? undefined }
  return { tone: 'good', icon: 'check', title: 'You’re online', body: `${server.players_online ? `${playing(server.players_online)}. ` : ''}We can’t check ${game ? `${game}’s` : 'your'} server.` }
}

function notOnline(status: Pick<Status, 'state' | 'update'>, website: boolean | undefined): Answer {
  switch (status.state) {
    case 'connecting':
      return { tone: 'plain', icon: null, title: 'Connecting…' }
    case 'waiting_for_network':
      return { tone: 'plain', icon: null, title: 'Almost ready', body: 'This takes a minute or two.' }
    case 'offline':
      if (website) {
        return {
          tone: 'bad',
          icon: 'signal-off',
          title: 'Your network may block us',
          body: 'Try another network.',
          how: 'The host app needs UDP port 7844, going out. Allow it in your firewall or router. At school or work, ask whoever runs the network.',
        }
      }
      // Not known yet whether our website answers: no advice that may be wrong.
      if (website === undefined) return { tone: 'bad', icon: 'signal-off', title: 'Can’t reach us' }
      return { tone: 'bad', icon: 'signal-off', title: 'Can’t reach us', body: 'Check your internet.' }
    case 'no_locations':
      return { tone: 'bad', icon: 'signal-off', title: 'No locations yet', body: 'Restart the host app.' }
    case 'paused':
      return { tone: 'bad', icon: 'lock', title: 'Your account is paused', body: 'Sign in on the website to see why.' }
    case 'update_needed':
      return { tone: 'bad', icon: 'download', title: 'Update needed', body: status.update.can_install ? 'Update it in Settings.' : 'Get the new host app from the website.' }
    default:
      return { tone: 'warn', icon: 'alert', title: headline(status).title }
  }
}
