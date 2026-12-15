import { describe, expect, it } from 'vitest'
import * as fx from '../mock/fixtures.ts'
import { answer, usualPort, type Facts } from './fix.ts'

const [other, wrong] = fx.servers('wrong_port') as [Facts['server'], Facts['server']]
const games = fx.games('wrong_port').games

describe('usualPort', () => {
  it('is the game’s usual port when its server runs there', () => {
    expect(usualPort(wrong, games, [other, wrong])).toBe(7777)
    expect(usualPort({ ...wrong, local_target: null }, games, [other, wrong])).toBe(7777)
  })
  it('is never a guess', () => {
    const not = (s: Partial<Facts['server']>, g = games, all = [other]) => expect(usualPort({ ...wrong, ...s }, g, all)).toBeNull()
    not({ local_target: '127.0.0.1:7777' })
    not({ local_target: '192.168.1.5:7778' })
    not({ needs_port: 30001 })
    not({}, games, [{ ...other, local_target: '127.0.0.1:7777' }])
    // Another game uses the same port, so nobody knows which one runs.
    not({}, games.map((g) => ({ ...g, running: null })))
  })
})

describe('answer', () => {
  const facts: Facts = { status: fx.status('online'), server: other, servers: [other], games, connections: fx.connections('online'), website: undefined }
  it('does not promise what it cannot see', () => {
    expect(answer(facts).title).toBe('Players can join')
    expect(answer({ ...facts, server: { ...other, server_running: null } })).toMatchObject({ title: 'You’re online', body: '3 playing. We can’t check Minecraft: Java Edition’s server.' })
  })
  it('a switch the host made, or an old one, is no news', () => {
    const c = fx.connections('backup_route')
    expect(answer({ ...facts, connections: c }).tone).toBe('warn')
    expect(answer({ ...facts, connections: { ...c, last_switch: { ...c.last_switch!, ago_s: 900 } } }).tone).toBe('good')
    expect(answer({ ...facts, connections: { ...c, locations: c.locations.map((l) => ({ ...l, state: 'not_needed' as const })) } }).tone).toBe('good')
  })
  it('is still finding out while the games haven’t caught up with being online', () => {
    for (const problem of ['not_connected', 'not_set_up'] as const) {
      expect(answer({ ...facts, server: { ...other, state: 'offline', problem } })).toMatchObject({ icon: null, title: 'Connecting…' })
    }
  })
  it('gives no advice about the internet before it knows whether our website answers', () => {
    const offline = { ...facts, status: fx.status('offline') }
    expect(answer({ ...offline, website: undefined })).toEqual({ tone: 'bad', icon: 'signal-off', title: 'Can’t reach us' })
    expect(answer({ ...offline, website: false }).body).toBe('Check your internet.')
    expect(answer({ ...offline, website: true }).title).toBe('Your network may block us')
  })
  it('stays short', () => {
    for (const s of fx.SCENARIOS) {
      for (const server of fx.servers(s)) {
        const a = answer({ status: fx.status(s), server, servers: fx.servers(s), games: fx.games(s).games, connections: fx.connections(s), website: true })
        expect(a.title.split(' ').length, a.title).toBeLessThanOrEqual(6)
        expect((a.body ?? '').split(' ').length, a.body).toBeLessThanOrEqual(8)
      }
    }
  })
})
