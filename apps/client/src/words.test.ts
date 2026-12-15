import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import * as fx from '../mock/fixtures.ts'
import { CSP } from '../mock/server.ts'
import type { Check, Location } from './api/types.ts'
import { ago, checkWords, claimError, duration, eventText, gameChecks, headline, locationState, backupLossTone, lossTone, mbps, notAdded, percent, ping, portError, publicPort, reportContents, reportError, startError, switchingSoon, trendWords } from './words.ts'

const agentSrc = (f: string) => readFileSync(resolve(import.meta.dirname, '../../../crates/agent/src', f), 'utf8')

/** Words a host must never see: internal terms. */
export const BANNED = /\b(pop|pops|tunnels?|agents?|mesh|layer ?[34]|l[34]|rtt|claim(ed|ing)?|cgnat|profile)\b/i

describe('words', () => {
  it('has plain words for every check overlobby doctor runs', () => {
    const names = new Set([...agentSrc('doctor.rs').matchAll(/\b(?:ok|warn|fail)\(\s*"([^"]+)"/g)].map((m) => m[1]!))
    expect(names.size).toBeGreaterThanOrEqual(5)
    for (const name of names) {
      for (const result of ['ok', 'warn', 'fail'] as const) {
        const w = checkWords({ name, result, detail: 'x' })
        expect(w.title, `${name} ${result}`).not.toBe(name)
        expect(w.title + (w.fix ?? '')).not.toMatch(BANNED)
        if (result !== 'ok') expect(w.fix, `${name} ${result} needs a fix`).toBeTruthy()
      }
    }
  })

  it('tells the problems of a game apart by the codes overlobby doctor sends', () => {
    const codes = [...agentSrc('doctor.rs').matchAll(/coded\(\s*"([a-z_]+)"/g)].map((m) => m[1] as NonNullable<Check['code']>)
    const title = (code: NonNullable<Check['code']>) => checkWords({ name: 'local target', result: 'warn', detail: 'x', code }).title
    expect(Object.fromEntries(codes.map((c) => [c, title(c)]))).toEqual({
      not_answering: 'Your game isn’t answering',
    })
  })

  it('words every event kind the agent sends', () => {
    const kinds = [...agentSrc('local/events.rs').matchAll(/pub const [A-Z_]+: &str = "([a-z_]+)"/g)].map((m) => m[1]!)
    expect(kinds.length).toBeGreaterThan(10)
    for (const kind of kinds) {
      const text = eventText({ seq: 1, at_unix_ms: 0, kind, level: 'info', text: 'FALLBACK', data: { location: 'Amsterdam', name: 'x', from: 'a', to: 'b' } })
      expect(text, kind).not.toBe('FALLBACK')
      expect(text).not.toMatch(BANNED)
    }
  })

  it('words every reason a bug report was not sent', () => {
    for (const c of ['no_internet', 'busy', 'refused', 'no_api_url', 'report_failed', 'stopped', 'stopping', 'timeout']) expect(reportError(c)).not.toMatch(BANNED)
  })

  it('keeps every state, problem and setup error free of jargon', () => {
    for (const s of fx.SCENARIOS) {
      const h = headline(fx.status(s))
      expect(h.title + h.short + h.body).not.toMatch(BANNED)
    }
    for (const c of ['no_api_url', 'rejected', 'expired', 'no_internet', 'already_claimed', 'busy', 'save_failed', 'bad_api_url', 'other']) {
      const m = claimError(c)
      expect(m).not.toMatch(BANNED)
      // What happened, then what to do: at most two or three short sentences.
      for (const sentence of m.split('. ')) expect(sentence.split(' ').length, m).toBeLessThanOrEqual(20)
    }
  })

  it('says a location state it does not know is unknown, not offline', () => {
    const l = { in_use: false, closing: false, refused: null }
    expect(locationState({ ...l, state: 'waiting' })).toEqual({ status: 'offline', label: 'Trying again soon' })
    expect(locationState({ ...l, state: 'something_new' as Location['state'] })).toEqual({ status: 'unknown', label: 'Unknown' })
  })

  it('never shows an unknown or tiny number as zero', () => {
    expect([null, 0, 0.4, 2, 5].map(lossTone)).toEqual(['unknown', 'good', 'good', 'ok', 'bad'])
    expect([0, 0.4, 12.3].map(percent)).toEqual(['0 %', '0.4 %', '12 %'])
    expect([0, 900, 1_240_000, 9_960_000, 24_400_000].map(mbps)).toEqual(['0 Mbps', '<0.1 Mbps', '1.2 Mbps', '10 Mbps', '24 Mbps'])
    expect(trendWords([null, 1, 3, null], percent)).toBe('lowest 1.0 %, highest 3.0 %, no latest reading')
    expect([null, 1.7, 2.4, 6].map(backupLossTone)).toEqual(['unknown', 'good', 'ok', 'bad'])
    expect(trendWords([null], percent)).toBe('no readings yet')
  })

  it('shows a ping under 0.05 ms as under 1 ms, never 0.0 ms', () => {
    expect([0, 0.04, 0.3, 4.21, 18.4].map(ping)).toEqual(['<1 ms', '<1 ms', '0.3 ms', '4.2 ms', '18 ms'])
  })

  it('tells a host app that isn’t running from one that is slow', () => {
    for (const f of [portError, reportError, startError]) {
      expect(f('stopped')).toMatch(/isn’t running. Start it/)
      for (const c of ['stopping', 'timeout']) expect(f(c)).not.toMatch(/Start it/)
    }
  })

  it('says a bug report holds players’ IP addresses, and Boost’s log only on a PC with Boost', () => {
    for (const boost of [false, true]) {
      const all = reportContents(boost).join('\n')
      expect(all).not.toMatch(BANNED)
      expect(all).toMatch(/their ping and IP addresses/)
      expect(all.includes('Boost')).toBe(boost)
    }
  })

  it('says one second, one hour and one day, not “1 seconds”', () => {
    expect(duration(1)).toBe('1 second')
    expect(duration(45)).toBe('45 seconds')
    expect(duration(86400)).toBe('1 day')
    expect(duration(3 * 86400)).toBe('3 days')
    expect(ago(60)).toBe('1 min ago')
    expect(ago(3600)).toBe('1 hour ago')
    expect(ago(86400)).toBe('1 day ago')
  })

  it('serves the mock with the agent’s exact security policy', () => {
    const rust = agentSrc('local/server.rs')
    const m = /pub const CSP: &str = "([^"]+)\\\n([^"]+)";/.exec(rust)
    expect(m, 'CSP constant in server.rs').toBeTruthy()
    expect(CSP).toBe(m![1]! + m![2]!.trimStart())
  })
})

it('keeps another game’s checks and the TCP test of a UDP game off a game’s page', () => {
  const check = (code: NonNullable<Check['code']>, tunnel_id = 7): Check => ({ name: 'local target', result: 'warn', detail: 'x', code, tunnel_id })
  const all = [check('not_answering'), check('not_answering', 8)]
  const server = (protocol: 'tcp' | 'udp') => ({ id: '7', problem: null, ports: [{ protocol }] })
  expect(gameChecks(all, server('tcp'))).toEqual([all[0]])
  expect(gameChecks(all, server('udp'))).toEqual([])
  expect(gameChecks(all, { ...server('tcp'), problem: 'game_server_not_answering' })).toEqual([])
})

it('writes a range of ports', () => {
  expect(publicPort({ public: '198.51.100.7:30001', count: 4 })).toBe('198.51.100.7:30001 to 30004')
  expect(publicPort({ public: '198.51.100.7:30001', count: 1 })).toBe('198.51.100.7:30001')
  expect(publicPort({ public: null, count: 1 })).toBeNull()
})

it('a custom game on the same port counts as added', () => {
  const games = fx.games('online').games.filter((g) => g.profile === 'terraria')
  expect(notAdded(games, [])).toEqual(games)
  expect(notAdded(games, [{ game: null, local_target: '127.0.0.1:7777' }])).toEqual([])
})

it('says when the host app is about to move to a faster location', () => {
  const l = (ping_ms: number | null, more = {}) => ({ state: 'connected' as const, in_use: false, closing: false, ping_ms, ...more })
  expect(switchingSoon(l(13), l(83, { in_use: true }))).toBe(true)
  expect(switchingSoon(l(75), l(83))).toBe(false)
  expect(switchingSoon(l(13, { state: 'not_needed' }), l(83))).toBe(false)
  expect(switchingSoon(l(13), l(null))).toBe(false)
  expect(switchingSoon(l(13), undefined)).toBe(false)
})
