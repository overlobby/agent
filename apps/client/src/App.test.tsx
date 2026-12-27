import { act, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { MOCK_TICKET, MOCK_TOKEN } from '../mock/api.ts'
import { SCENARIOS, type Scenario } from '../mock/fixtures.ts'
import type { Status } from './api/types.ts'
import { ErrorBoundary } from './components/ErrorBoundary.tsx'
import { agent, calls } from './test/mock-fetch.ts'
import { renderApp } from './test/render.tsx'
import { BANNED } from './words.test.ts'

/** Visible text outside "Details" folds (which may name technical things) and the settings file's path. */
function visibleText(): string {
  const clone = document.body.cloneNode(true) as HTMLElement
  clone.querySelectorAll('details, .path').forEach((d) => d.remove())
  return clone.textContent ?? ''
}

async function show(path: string, scenario: Scenario = 'online') {
  agent.scenario = scenario
  const r = await renderApp(path)
  await screen.findByRole('heading', { level: 1 })
  return r
}

const group = (name: string) => screen.findByRole('region', { name })

describe('overview', () => {
  it('shows who plays, the games, boost and the location in use', async () => {
    const { user } = await show('/')
    expect(screen.getByRole('heading', { level: 1, name: 'Overview' })).toBeInTheDocument()
    const main = within(screen.getByRole('main'))
    expect(main.getByRole('link', { name: /^Playing now/ })).toHaveTextContent('Playing now3')
    expect(within(await group('Connection')).getAllByRole('listitem')).toHaveLength(1)
    await user.click(main.getByRole('link', { name: /^Games/ }))
    expect(screen.getByRole('heading', { level: 1, name: 'Games' })).toHaveFocus()
  })

  it('counts the games that need a fix', async () => {
    await show('/', 'problems')
    expect(await screen.findByText(/needs? a fix$/)).toBeInTheDocument()
  })

  it('makes up no numbers while offline', async () => {
    await show('/', 'offline')
    expect(screen.getByRole('link', { name: /^Playing now/ })).toHaveTextContent('Playing nowUnknown')
    expect(screen.queryByRole('region', { name: 'Connection' })).toBeNull()
  })

  it('offers a game that runs here only while there are no games, and adds nothing by itself', async () => {
    const { unmount, user } = await show('/', 'no_servers')
    expect(await screen.findByText('Minecraft: Java Edition looks like it’s running')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Add on website: Minecraft: Java Edition' })).toHaveAttribute('href', 'https://dashboard.example.gg/tunnels/new?game=minecraft-java')
    expect(screen.queryByText('No games yet'), 'one offer, not two').toBeNull()
    expect(calls.every((c) => c.method === 'GET')).toBe(true)
    await user.click(screen.getByRole('button', { name: 'Hide Minecraft: Java Edition' }))
    await user.click(screen.getByRole('button', { name: 'Hide Terraria' }))
    expect(screen.getByText('No games yet')).toBeInTheDocument()
    unmount()
    await show('/')
    await group('Connection')
    expect(screen.queryByText(/looks like it’s running/)).toBeNull()
  })
})

describe('servers', () => {
  it('lists servers with their state and join address', async () => {
    await show('/games')
    const row = (await screen.findByRole('heading', { level: 2, name: 'cozy-otter' })).closest('li')!
    expect(row.querySelector('code')).toHaveTextContent(/^cozy-otter\.example\.gg$/)
    expect(within(row).getByText('Minecraft: Java Edition')).toBeInTheDocument()
    expect(within(row).getByText('3 playing')).toBeInTheDocument()
    expect(within(row).getByText('Online')).toBeInTheDocument()
    expect(screen.getByText('Sams-PC').parentElement).toHaveTextContent('Sams-PCOnline')
  })

  it('copies a join address and says so', async () => {
    const { user } = await show('/games')
    const writeText = vi.fn(async () => {})
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true })
    const button = await screen.findByRole('button', { name: 'Copy address of cozy-otter' })
    await user.click(button)
    expect(writeText).toHaveBeenCalledWith('cozy-otter.example.gg')
    expect(button).toHaveAccessibleName('Copied')
    expect(screen.getByText('Copied to your clipboard.')).toBeInTheDocument()
  })

  it('shows problems with one-line fixes', async () => {
    await show('/games', 'problems')
    expect(await screen.findByText('Start your server')).toBeInTheDocument()
    expect(screen.getByRole('heading', { level: 2, name: 'Game 1044' })).toBeInTheDocument()
    expect(screen.getByText('Set the port')).toBeInTheDocument()
    expect(screen.getByText('Needs a fix')).toBeInTheDocument()
  })

  it('has an empty state', async () => {
    const { user } = await show('/games', 'no_servers')
    await user.click(await screen.findByRole('button', { name: 'Hide Minecraft: Java Edition' }))
    expect(screen.queryByText('No games yet'), 'one offer, not two').toBeNull()
    await user.click(screen.getByRole('button', { name: 'Hide Terraria' }))
    expect(screen.getByText('No games yet')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Add on website' })).toHaveAttribute('href', 'https://dashboard.example.gg/tunnels/new')
  })

  it.each([
    ['offline', 'Can’t reach our locations', 'Offline'],
    ['connecting', 'Connecting…', 'Connecting…'],
    ['waiting_for_network', 'Almost ready', 'Almost ready'],
  ] as const)('says %s once, above the servers and by this computer', async (scenario, title, short) => {
    await show('/games', scenario)
    await screen.findByRole('heading', { level: 2, name: 'cozy-otter' })
    expect(within(screen.getByRole('main')).getByText(title)).toBeInTheDocument()
    expect(screen.getByText('Sams-PC').parentElement).toHaveTextContent(`Sams-PC${short}`)
  })

  it('opens a game’s own page, and comes back', async () => {
    const { user } = await show('/games')
    await user.click(await screen.findByRole('link', { name: 'cozy-otter' }))
    expect(screen.getByRole('heading', { level: 1, name: 'cozy-otter' })).toHaveFocus()
    expect(screen.getByRole('link', { name: 'Games' })).toHaveAttribute('aria-current', 'true')
    await user.click(screen.getByRole('link', { name: 'Back to Games' }))
    expect(screen.getByRole('heading', { level: 1, name: 'Games' })).toBeInTheDocument()
  })

  it('offers to add a game that runs here, until the host hides it', async () => {
    const { user, unmount } = await show('/games', 'no_servers')
    expect(await screen.findByText('Minecraft: Java Edition looks like it’s running')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Add on website: Minecraft: Java Edition' })).toHaveAttribute('href', 'https://dashboard.example.gg/tunnels/new?game=minecraft-java')
    await user.click(screen.getByRole('button', { name: 'Hide Minecraft: Java Edition' }))
    expect(screen.getByText('Terraria looks like it’s running')).toBeInTheDocument()
    unmount()
    await show('/games', 'no_servers')
    expect(await screen.findByText('Terraria looks like it’s running')).toBeInTheDocument()
  })

  it('links to the website to add a game', async () => {
    await show('/games')
    expect(await screen.findByRole('link', { name: 'Add on website' })).toHaveAttribute('href', 'https://dashboard.example.gg/tunnels/new')
  })

  it('has no link to add a game without the website’s address', async () => {
    await show('/games', 'problems')
    await waitFor(() => expect(calls.some((c) => c.path === '/local/v1/games')).toBe(true))
    expect(screen.queryByRole('link', { name: /^Add/ })).toBeNull()
  })

  it('does not offer a game that is already added', async () => {
    await show('/games')
    await waitFor(() => expect(calls.some((c) => c.path === '/local/v1/games')).toBe(true))
    await screen.findByRole('heading', { level: 2, name: 'cozy-otter' })
    expect(screen.queryByText(/looks like it’s running/)).toBeNull()
  })
})

describe('one game', () => {
  it('shows how players join and where it runs', async () => {
    await show('/games/1043', 'live_route')
    const join = await group('Server')
    expect(join).toHaveTextContent('brave-heron.example.gg:7777')
    expect(join).toHaveTextContent('198.51.100.7:7777 TCP')
    expect(join).toHaveTextContent('Can change')
    expect(join).toHaveTextContent('127.0.0.1:7777')
    expect(screen.getByText('Server ping').closest('.item')).toHaveTextContent('Unknown')
    expect(await screen.findByRole('link', { name: 'Manage' })).toHaveAttribute('href', 'https://dashboard.example.gg/tunnels/brave-heron')
  })

  it('lists each player with their ping when the host app measures it (test data)', async () => {
    await show('/games/1042', 'live_route')
    const list = await screen.findByRole('list', { name: 'Who’s playing on cozy-otter' })
    const rows = within(list).getAllByRole('listitem')
    expect(rows).toHaveLength(4)
    await waitFor(() => expect(rows[1]).toHaveTextContent('Joins through Amsterdam'))
    expect(rows[0]).toHaveTextContent(/Player 1.*Frankfurt.*1 h 15 min.*24 ms to Frankfurt.*Ping to your server: 55 ms.*good/)
    expect(rows[1]).toHaveTextContent(/Player 2.*88 ms to Amsterdam.*Ping to your server: 112 ms.*ok/)
    expect(rows[2]).toHaveTextContent(/Ping to your server: 174 ms.*slow/)
    expect(within(rows[1]!).getByRole('img', { name: /^Ping of Player 2 to Amsterdam, last 10 minutes: lowest 70 ms, highest 110 ms/ })).toBeInTheDocument()
    // Not known all the way: the number says what it is, and no graph is made up.
    expect(rows[3]).toHaveTextContent(/Player 4.*Measured when they joined.*Ping: 47 ms.*to Amsterdam$/)
    expect(within(rows[3]!).queryByRole('img')).toBeNull()
    expect(screen.getByText('Server ping').closest('.item')).toHaveTextContent('0.3 ms')
  })

  it('keeps an unknown ping unknown (test data)', async () => {
    const { unmount } = await show('/games/1042', 'backup_route')
    expect(await screen.findByRole('list', { name: 'Who’s playing on cozy-otter' })).toHaveTextContent('Unknown')
    unmount()
    await show('/games/1042')
    expect(await screen.findByText('3 playing')).toBeInTheDocument()
  })

  it('says what stops players, with one thing to do', async () => {
    const { user, unmount } = await show('/games/1042', 'problems')
    const fix = await screen.findByRole('region', { name: 'Can players join?' })
    expect(within(fix).getByRole('heading', { name: 'Start your server' })).toBeInTheDocument()
    expect(within(fix).getByText('Nothing runs on port 25565.')).toBeInTheDocument()
    await user.click(within(fix).getByRole('button', { name: 'Change port' }))
    expect(screen.getByRole('textbox', { name: 'Port your server uses' })).toHaveFocus()
    unmount()
    await show('/games/1044', 'problems')
    expect(await screen.findByRole('heading', { name: 'Set the port' })).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Manage' })).toBeNull()
  })

  it('fixes a wrong port with one button', async () => {
    const { user } = await show('/games/1043', 'wrong_port')
    const fix = await screen.findByRole('region', { name: 'Can players join?' })
    expect(await within(fix).findByRole('heading', { name: 'Wrong port' })).toBeInTheDocument()
    expect(fix).toHaveTextContent('From port 7778 to 7777')
    await user.click(within(fix).getByRole('button', { name: 'Fix it' }))
    expect(await within(fix).findByRole('heading', { name: 'Players can join' })).toHaveFocus()
    expect(JSON.parse(calls.find((c) => c.path === '/local/v1/servers/port')!.body)).toEqual({ id: '1043', port: 7777 })
  })

  it('offers the form when the button cannot save', async () => {
    agent.readOnly = true
    const { user } = await show('/games/1043', 'wrong_port')
    await user.click(await screen.findByRole('button', { name: 'Fix it' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('isn’t allowed to change its settings file here')
    expect(screen.queryByRole('button', { name: 'Fix it' })).toBeNull()
  })

  it('tells a network that blocks us from no internet', async () => {
    const { unmount } = await show('/games/1042', 'offline')
    expect(await screen.findByRole('heading', { name: 'Your network may block us' })).toBeInTheDocument()
    unmount()
    agent.website = false
    await show('/games/1042', 'offline')
    expect(await screen.findByRole('heading', { name: 'Can’t reach us' })).toBeInTheDocument()
  })

  it('says when a location failed and where the game went', async () => {
    await show('/games/1042', 'backup_route')
    expect(await screen.findByRole('heading', { name: 'Amsterdam isn’t answering' })).toBeInTheDocument()
    expect(screen.getByText('We moved you.')).toBeInTheDocument()
  })

  it('changes the port, and the fix takes effect', async () => {
    const { user } = await show('/games/1044', 'problems')
    await user.click((await screen.findAllByRole('button', { name: 'Set port' }))[0]!)
    const input = screen.getByRole('textbox', { name: 'Port your server uses' })
    expect(input).toHaveFocus()
    for (const bad of ['0', '65536', 'abc']) {
      await user.clear(input)
      await user.type(input, `${bad}{Enter}`)
      expect(screen.getByRole('alert')).toHaveTextContent('Type a port from 1 to 65535.')
    }
    expect(calls.some((c) => c.path === '/local/v1/servers/port')).toBe(false)
    await user.clear(input)
    await user.type(input, '30001{Enter}')
    expect(await screen.findByText('127.0.0.1:30001')).toBeInTheDocument()
    expect(JSON.parse(calls.find((c) => c.path === '/local/v1/servers/port')!.body)).toEqual({ id: '1044', port: 30001 })
    expect(screen.getByRole('button', { name: 'Change port' })).toHaveFocus()
    expect(await screen.findByRole('heading', { name: 'Players can join' })).toBeInTheDocument()
  })

  it('sets the port of a mod next to the game, and leaves the game’s', async () => {
    const { user } = await show('/games/1042', 'live_route')
    expect(await screen.findByText('127.0.0.1:24454')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Set port of Other (TCP)' }))
    const input = screen.getByRole('textbox', { name: 'Port of Other (TCP)' })
    expect(input).toHaveFocus()
    await user.type(input, '9987{Enter}')
    expect(await screen.findByText('127.0.0.1:9987')).toBeInTheDocument()
    expect(screen.getByText('127.0.0.1:25565')).toBeInTheDocument()
    expect(JSON.parse(calls.find((c) => c.path === '/local/v1/servers/port')!.body)).toEqual({ id: '1042', port: 9987, extra: 'generic-tcp' })
    expect(screen.getByRole('button', { name: 'Change port of Other (TCP)' })).toHaveFocus()
  })

  it('says which port a game needs when it only works on one', async () => {
    const answer = agent.handle.bind(agent)
    vi.spyOn(agent, 'handle').mockImplementation((req) => {
      const r = answer(req)
      if (req.path !== '/local/v1/servers') return r
      const { servers } = r.body as { servers: { id: string }[] }
      return { ...r, body: { servers: servers.map((s) => (s.id === '1044' ? { ...s, needs_port: 30001 } : s)) } }
    })
    const { user } = await show('/games/1044', 'problems')
    await user.click((await screen.findAllByRole('button', { name: 'Set port' }))[0]!)
    expect(screen.getByRole('textbox', { name: 'Port your server uses' })).toHaveValue('30001')
    expect(screen.getByText('Must be 30001, in the game’s settings too.')).toBeInTheDocument()
  })

  it('says which ports a game with several uses, and keeps them all in range', async () => {
    const answer = agent.handle.bind(agent)
    vi.spyOn(agent, 'handle').mockImplementation((req) => {
      const r = answer(req)
      if (req.path !== '/local/v1/servers') return r
      const { servers } = r.body as { servers: { id: string }[] }
      return { ...r, body: { servers: servers.map((s) => ({ ...s, port_span: 3 })) } }
    })
    const { user } = await show('/games/1042')
    await user.click(await screen.findByRole('button', { name: 'Change port' }))
    const input = screen.getByRole('textbox', { name: 'First port your server uses' })
    await user.clear(input)
    await user.type(input, '2456')
    expect(screen.getByText('Uses 2456 to 2458')).toBeInTheDocument()
    await user.clear(input)
    await user.type(input, '65534{Enter}')
    expect(screen.getByRole('alert')).toHaveTextContent('Type a port from 1 to 65533.')
  })

  it('chooses the PROXY protocol version from a list, and keeps it', async () => {
    const { user } = await show('/games/1042')
    const list = await screen.findByRole('combobox', { name: 'PROXY protocol' })
    expect(within(list).getAllByRole('option').map((o) => o.textContent)).toEqual(['Off', 'Version 1', 'Version 2'])
    expect(list).toHaveValue('off')
    await user.selectOptions(list, 'Version 2')
    expect(await screen.findByText('PROXY protocol saved.')).toBeInTheDocument()
    expect(JSON.parse(calls.find((c) => c.path === '/local/v1/servers/proxy-protocol')!.body)).toEqual({ id: '1042', tcp: 'v2' })
    expect(list).toHaveValue('v2')
  })

  it('goes back to the version in use, and says how to do it by hand, when it cannot save', async () => {
    agent.readOnly = true
    const { user } = await show('/games/1042')
    const list = await screen.findByRole('combobox', { name: 'PROXY protocol' })
    await user.selectOptions(list, 'Version 1')
    expect(await screen.findByRole('alert')).toHaveTextContent('isn’t allowed to change its settings file')
    expect(list).toHaveValue('off')
    expect(screen.getByText(/proxy_protocol = "v1"/)).toBeInTheDocument()
  })

  it('checks again once the server answers, and forgets what an earlier check said', async () => {
    const connection = await show('/connection', 'problems')
    expect(await screen.findByText('The game for cozy-otter isn’t answering')).toBeInTheDocument()
    await connection.user.click(screen.getByRole('link', { name: 'Games' }))
    await connection.user.click(await screen.findByRole('link', { name: 'cozy-otter' }))
    expect(await screen.findByText('Start your server')).toBeInTheDocument()
    const runs = () => calls.filter((c) => c.path === '/local/v1/doctor').length
    const before = runs()
    act(() => {
      agent.scenario = 'online'
    })
    await waitFor(() => expect(screen.queryByText('Start your server')).toBeNull(), { timeout: 4000 })
    expect(screen.queryByText('The game for cozy-otter isn’t answering')).toBeNull()
    await waitFor(() => expect(runs()).toBe(before + 1))
    expect(screen.queryByText('The game for cozy-otter isn’t answering')).toBeNull()
  })

  it('shows how to do it by hand when the settings file can’t be changed', async () => {
    const { user } = await show('/games/1042')
    agent.readOnly = true
    await user.click(await screen.findByRole('button', { name: 'Change port' }))
    expect(screen.getByRole('textbox')).toHaveValue('25565')
    await user.click(screen.getByRole('button', { name: 'Save' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('isn’t allowed to change its settings file here')
    expect(screen.getByText(/id = "1042"/)).toBeInTheDocument()
    await user.keyboard('{Escape}')
  })

  it('does not say who is playing while offline', async () => {
    await show('/games/1042', 'offline')
    expect(await screen.findByText('Your network may block us')).toBeInTheDocument()
    expect(screen.queryByRole('region', { name: 'Who’s playing' })).toBeNull()
  })

  it('says so when the game is gone', async () => {
    await show('/games/9')
    expect(await screen.findByText('This game isn’t here any more')).toBeInTheDocument()
  })
})

describe('setup', () => {
  const APPROVAL = 'https://dashboard.example.gg/claim?code=WDJB-MJHT'
  const open = vi.fn<typeof window.open>()
  beforeEach(() => {
    open.mockReset().mockReturnValue({ opener: window } as unknown as Window)
    vi.stubGlobal('open', open)
  })

  it('fills the window until this computer has an account', async () => {
    const { user } = await show('/settings', 'not_set_up')
    expect(await screen.findByRole('heading', { level: 1, name: 'Set up this computer' })).toBeInTheDocument()
    expect(screen.queryByRole('navigation', { name: 'Main' })).toBeNull()
    await user.click(screen.getByRole('button', { name: 'Pair this computer' }))
    expect(await screen.findByText('WDJB-MJHT', {}, { timeout: 3000 })).toBeInTheDocument()
    expect(screen.getByRole('heading', { level: 1, name: 'Press Pair in your browser' })).toHaveFocus()
    expect(open.mock.calls).toEqual([[APPROVAL, '_blank']])
    expect(open.mock.results[0]!.value).toEqual({ opener: null })
    const link = screen.getByRole('link', { name: 'Open the page again' })
    expect(link).toHaveAttribute('href', APPROVAL)
    expect(link).toHaveAttribute('rel', 'noopener noreferrer')
    expect(link).toHaveAttribute('target', '_blank')
    expect(screen.getByText(/The code works for 10 more minutes\./)).toBeInTheDocument()
    expect(screen.queryByText('0219-fba7-0241-53af')).toBeNull()
    const post = calls.find((c) => c.method === 'POST' && c.path === '/local/v1/claim')!
    expect(post.headers['content-type']).toBe('application/json')

    act(() => {
      agent.handle({ method: 'POST', path: '/__mock/claim', headers: {}, body: '{"state":"approved"}' })
    })
    // The mock is paired at once, so the app itself follows without a click.
    expect(await screen.findByRole('navigation', { name: 'Main' }, { timeout: 5000 })).toBeInTheDocument()
    expect(open).toHaveBeenCalledTimes(1)
  })

  it('leaves the way there to the button when the page may not have opened', async () => {
    open.mockReturnValue(null)
    const { user } = await show('/', 'not_set_up')
    await user.click(await screen.findByRole('button', { name: 'Pair this computer' }))
    const link = await screen.findByRole('link', { name: 'Open the page' }, { timeout: 3000 })
    expect(open).toHaveBeenCalledTimes(1)
    link.addEventListener('click', (e) => e.preventDefault())
    await user.click(link)
    expect(link).toHaveAccessibleName('Open the page again')
  })

  it('never opens the page for a claim that was already waiting', async () => {
    const start = () => agent.handle({ method: 'POST', path: '/local/v1/claim', headers: { authorization: `Bearer ${MOCK_TOKEN}`, origin: 'http://x', 'content-type': 'application/json' }, body: '' })
    const poll = () => agent.handle({ method: 'GET', path: '/local/v1/claim', headers: { authorization: `Bearer ${MOCK_TOKEN}` }, body: '' })
    agent.scenario = 'not_set_up'
    start()
    const { unmount } = await show('/', 'not_set_up')
    expect(await screen.findByRole('link', { name: 'Open the page' }, { timeout: 3000 })).toBeInTheDocument()
    unmount()
    // Another page starts one after this page last looked.
    agent.claim = { ...agent.claim, state: 'cancelled', code: null }
    const { user } = await show('/', 'not_set_up')
    const button = await screen.findByRole('button', { name: 'Pair this computer' })
    start()
    poll()
    await user.click(button)
    expect(await screen.findByRole('link', { name: 'Open the page' }, { timeout: 3000 })).toBeInTheDocument()
    expect(open).not.toHaveBeenCalled()
  })

  it('opens no link that isn’t a web link', async () => {
    const { user } = await show('/', 'not_set_up')
    await user.click(await screen.findByRole('button', { name: 'Pair this computer' }))
    agent.claim = { ...agent.claim, state: 'waiting', code: 'WDJB-MJHT', approval_url: 'javascript:alert(1)' }
    expect(await screen.findByText('WDJB-MJHT', {}, { timeout: 3000 })).toBeInTheDocument()
    expect(open).not.toHaveBeenCalled()
    expect(screen.queryByRole('link', { name: /^Open the page/ })).toBeNull()
  })

  it('explains a failed setup and offers to try again', async () => {
    const { user } = await show('/', 'not_set_up')
    await user.click(await screen.findByRole('button', { name: 'Pair this computer' }))
    await screen.findByText('WDJB-MJHT', {}, { timeout: 3000 })
    act(() => {
      agent.handle({ method: 'POST', path: '/__mock/claim', headers: {}, body: '{"state":"failed","code":"expired"}' })
    })
    expect(await screen.findByRole('alert', {}, { timeout: 3000 })).toHaveTextContent('That code has expired. Get a new one.')
    expect(screen.getByRole('heading', { level: 1, name: 'Setup didn’t finish' })).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Try again' }))
    expect(await screen.findByText('WDJB-MJHT', {}, { timeout: 3000 })).toBeInTheDocument()
    // Each press opens the page of its own code.
    expect(open).toHaveBeenCalledTimes(2)
  })

  it('can be cancelled', async () => {
    const { user } = await show('/', 'not_set_up')
    await user.click(await screen.findByRole('button', { name: 'Pair this computer' }))
    await user.click(await screen.findByRole('button', { name: 'Cancel' }, { timeout: 3000 }))
    expect(await screen.findByRole('button', { name: 'Pair this computer' })).toBeInTheDocument()
  })
})

describe('updates', () => {
  it('are switched off, and installed with a button', async () => {
    const { user } = await show('/settings')
    const auto = await screen.findByRole('switch', { name: 'Auto-update' })
    expect(auto).toBeChecked()
    await user.click(auto)
    await waitFor(() => expect(agent.update.auto).toBe(false))
    expect(screen.queryByText('Update ready')).not.toBeInTheDocument()
    agent.update.ready = '0.5.0'
    await user.click(await screen.findByRole('button', { name: 'Update to 0.5.0' }, { timeout: 4000 }))
    await screen.findByText('Updating…')
    expect(agent.update.installing).toBe(true)
  })

  it('are looked for with a button', async () => {
    const { user } = await show('/settings')
    await user.click(await screen.findByRole('button', { name: 'Check for updates' }))
    await screen.findByText('Checking…')
    agent.update = { checking: false }
    await screen.findByText('Up to date', {}, { timeout: 4000 })
    await user.click(screen.getByRole('button', { name: 'Check for updates' }))
    agent.update = { checking: false, error: 'HTTP 500' }
    await screen.findByText('We couldn’t check. Try again.', {}, { timeout: 4000 })
    await user.click(screen.getByRole('button', { name: 'Check for updates' }))
    agent.update = { checking: false, ready: '0.5.0' }
    await screen.findByRole('button', { name: 'Update to 0.5.0' }, { timeout: 4000 })
  }, 15_000)

  it('are only announced where the host app cannot install them', async () => {
    agent.update = { can_install: false, ready: '0.5.0' }
    await show('/settings')
    await screen.findByText('0.5.0 is out')
    expect(screen.queryByRole('switch', { name: 'Auto-update' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /Update to/ })).not.toBeInTheDocument()
  })
})

describe('boost routing', () => {
  it('is switched off and on on its own screen', async () => {
    const { user } = await show('/boost')
    const box = await screen.findByRole('switch', { name: 'Boost routing' })
    expect(box).toBeChecked()
    expect(box).toHaveAccessibleDescription(/Your other traffic isn’t touched/)
    await user.click(box)
    await waitFor(() => expect(agent.boost).toBe(false))
    await waitFor(() => expect(box).not.toBeChecked())
    await user.click(box)
    await waitFor(() => expect(agent.boost).toBe(true))
  })

  it('says which location a game goes through, and what that saves', async () => {
    await show('/boost', 'live_route')
    expect(await screen.findByRole('heading', { level: 2, name: 'Playing through Frankfurt' })).toBeInTheDocument()
    expect(screen.getByText('23 ms faster')).toBeInTheDocument()
    // This computer to Frankfurt, on to Warsaw, and to the host.
    expect(screen.getByText('Ping').nextElementSibling).toHaveTextContent(/^3\d ms$/)
    expect(screen.getByRole('img', { name: /^Download, last 10 minutes/ })).toBeInTheDocument()
  })

  it('says it is ready while no game is open', async () => {
    await show('/boost')
    expect(await screen.findByRole('heading', { level: 2, name: 'Ready' })).toBeInTheDocument()
    expect(screen.queryByText('Download')).toBeNull()
  })

  it('says when it does not work, or did not save', async () => {
    const { user } = await show('/boost', 'problems')
    expect(await screen.findByText('Not working right now')).toBeInTheDocument()
    agent.readOnly = true
    await user.click(screen.getByRole('switch', { name: 'Boost routing' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('This didn’t save. Try again.')
    expect(screen.getByRole('switch', { name: 'Boost routing' })).toBeChecked()
  })

  it('uses the location the player picks, or the best one', async () => {
    const { user } = await show('/boost')
    const picker = await screen.findByRole('button', { name: 'Location Automatic' })
    await user.click(picker)
    expect(screen.getAllByRole('option').map((o) => o.textContent)).toEqual(['AutomaticBest one', 'London14 ms', 'Frankfurt18 ms', 'Amsterdam21 ms', 'Madrid37 ms', 'Warsaw41 ms'])
    await user.click(screen.getByRole('option', { name: /Madrid/ }))
    await waitFor(() => expect(agent.boostLocation).toBe(4))
    await user.click(await screen.findByRole('button', { name: 'Location Madrid' }))
    await user.click(screen.getByRole('option', { name: /Automatic/ }))
    await waitFor(() => expect(agent.boostLocation).toBeNull())

    agent.readOnly = true
    await user.click(await screen.findByRole('button', { name: 'Location Automatic' }))
    await user.click(screen.getByRole('option', { name: /London/ }))
    expect(await screen.findByRole('alert')).toHaveTextContent('This didn’t save. Try again.')
    expect(screen.getByRole('button', { name: 'Location Automatic' })).toBeInTheDocument()
  })

  it('says when an open game is not at the picked location', async () => {
    const { user } = await show('/boost', 'live_route')
    await user.click(await screen.findByRole('button', { name: 'Location Automatic' }))
    await user.click(screen.getByRole('option', { name: /London/ }))
    expect(await screen.findByText('Used the next time you join a game.')).toBeInTheDocument()
    expect(screen.getByRole('heading', { level: 2, name: 'Playing through Frankfurt' })).toBeInTheDocument()
  })

  it('offers no location while it is off', async () => {
    const { user } = await show('/boost')
    await user.click(await screen.findByRole('switch', { name: 'Boost routing' }))
    await waitFor(() => expect(screen.queryByRole('button', { name: /^Location/ })).toBeNull())
  })

  it('is there for players, who need no account', async () => {
    await show('/', 'not_set_up')
    expect(await screen.findByRole('switch', { name: 'Boost routing' })).toBeChecked()
    expect(screen.getByRole('heading', { name: 'Only here to play?' })).toBeInTheDocument()
  })
})

describe('connection', () => {
  it('lists the location in use first, with measured pings', async () => {
    await show('/connection')
    const box = await group('Locations')
    await within(box).findByText('Amsterdam')
    expect(within(box).getAllByRole('listitem').map((li) => li.textContent)).toEqual([
      'AmsterdamIn useTraffic1.2 MbpsPacket loss0 %Ping23 ms',
      'FrankfurtReady as backupTraffic0 MbpsPacket loss2.4 %Ping31 ms',
    ])
  })

  it('keeps the locations that aren’t needed behind Show all', async () => {
    const { user } = await show('/connection', 'worldwide')
    const box = await group('Locations')
    await within(box).findByText('London')
    const rows = () => within(box).getAllByRole('listitem').map((li) => li.textContent)
    const linked = [
      'LondonIn useTraffic29 MbpsPacket loss0.8 %Ping8.6 ms',
      'FrankfurtReady as backupTraffic0 MbpsPacket loss0 %Ping19 ms',
    ]
    expect(rows()).toEqual(linked)
    await user.click(within(box).getByRole('button', { name: 'Show all' }))
    expect(rows()).toEqual([...linked, 'New YorkNot needed76 ms', 'Los AngelesNot needed141 ms'])
    expect(box.querySelectorAll('img')).toHaveLength(4)
    await user.click(within(box).getByRole('button', { name: 'Show less' }))
    expect(rows()).toEqual(linked)
  })

  describe('choosing locations', () => {
    const sent = () => calls.filter((c) => c.path === '/local/v1/locations').map((c) => JSON.parse(c.body) as unknown)
    const options = () => within(screen.getByRole('listbox')).getAllByRole('option').map((o) => o.textContent)
    const button = (role: 'Main' | 'Backup') => screen.findByRole('button', { name: new RegExp(`^${role} location `) })
    const choose = (primary: number | null, backup: number | null) => (agent.locations = { automatic: false, primary, backup })

    it('is automatic until the host turns that off, which keeps what is in use', async () => {
      const { user } = await show('/connection', 'worldwide')
      expect(await screen.findByRole('radio', { name: 'Automatic' })).toBeChecked()
      await user.click(screen.getByRole('radio', { name: 'Manual' }))
      expect(sent()).toEqual([{ automatic: false, primary: 3, backup: 4 }])
      expect(await button('Main')).toHaveAccessibleName('Main location London')
      expect(await button('Backup')).toHaveAccessibleName('Backup location Frankfurt')

      await user.click(await button('Backup'))
      expect(options()).toEqual(['AutomaticBest one left', 'Frankfurt19 ms', 'New York76 ms', 'Los Angeles141 ms', 'SingaporeNo answer'])
      await user.click(screen.getByRole('option', { name: /New York/ }))
      expect(screen.queryByRole('listbox')).toBeNull()
      expect(await button('Backup')).toHaveFocus()

      await user.click(await button('Main'))
      expect(options()).toEqual(['London8.6 ms', 'Frankfurt19 ms', 'New YorkBackup76 ms', 'Los Angeles141 ms', 'SingaporeNo answer'])
      await user.click(screen.getByRole('option', { name: /Los Angeles/ }))
      await waitFor(() => expect(screen.getByRole('region', { name: 'Main' })).toHaveTextContent('In use'))

      await user.click(screen.getByRole('radio', { name: 'Automatic' }))
      expect(await within(await group('Locations')).findByRole('button', { name: 'Show all' })).toBeInTheDocument()
      expect(sent().slice(1)).toEqual([
        { automatic: false, primary: 3, backup: 1 },
        { automatic: false, primary: 2, backup: 1 },
        { automatic: true, primary: null, backup: null },
      ])
    })

    it('shows readings for both', async () => {
      choose(3, 4)
      await show('/connection', 'worldwide')
      for (const [name, ms] of [['Main', '8.6 ms'], ['Backup', '19 ms']] as const) {
        const slot = within(await screen.findByRole('region', { name }))
        expect(slot.getByText('Ping').parentElement).toHaveTextContent(ms)
        expect(slot.getByText('Packet loss')).toBeInTheDocument()
        expect(slot.getByRole('img', { name: /^Traffic, last 10 minutes/ })).toBeInTheDocument()
      }
    })

    it('works with the keyboard', async () => {
      choose(3, 4)
      const { user } = await show('/connection', 'worldwide')
      ;(await button('Main')).focus()
      await user.keyboard('{Enter}')
      expect(screen.getByRole('listbox')).toHaveFocus()
      await user.keyboard('{End}{Escape}')
      expect(screen.queryByRole('listbox')).toBeNull()
      expect(sent()).toEqual([])
      // The backup becomes the main one: they swap.
      await user.keyboard('{Enter}{ArrowDown}{Enter}')
      expect(sent()).toEqual([{ automatic: false, primary: 4, backup: 3 }])
      await user.click(await button('Main'))
      await user.tab()
      expect(screen.queryByRole('listbox')).toBeNull()
    })

    it('shows what is used instead when the chosen one can’t be reached', async () => {
      choose(5, null)
      await show('/connection', 'worldwide')
      expect(await screen.findByRole('region', { name: 'Main' })).toHaveTextContent('Can’t reach it right now')
      expect(screen.getByText('In use for now').closest('.row')).toHaveTextContent('London')
      expect(await button('Backup')).toHaveAccessibleName('Backup location Automatic')
      expect(screen.getByRole('region', { name: 'Backup' })).toHaveTextContent('Frankfurt is ready')
    })

    it('asks again when we no longer have the chosen one', async () => {
      choose(null, null)
      await show('/connection', 'worldwide')
      expect(await button('Main')).toHaveAccessibleName('Main location Pick a location')
      expect(screen.getByText('Not available any more')).toBeInTheDocument()
    })

    it('never offers a backup next door to the main one', async () => {
      const answer = agent.handle.bind(agent)
      vi.spyOn(agent, 'handle').mockImplementation((req) => {
        const r = answer(req)
        if (req.path !== '/local/v1/connections') return r
        const body = r.body as { locations: { id: number }[] }
        return { ...r, body: { ...body, locations: body.locations.map((l) => (l.id > 2 ? { ...l, site: 'eu' } : l)) } }
      })
      const { user } = await show('/connection', 'worldwide')
      await user.click(await screen.findByRole('radio', { name: 'Manual' }))
      expect(sent()).toEqual([{ automatic: false, primary: 3, backup: 1 }])
      await user.click(await button('Backup'))
      expect(options()).toEqual(['AutomaticBest one left', 'New York76 ms', 'Los Angeles141 ms'])
    })

    it('stays automatic when it can’t save', async () => {
      agent.readOnly = true
      const { user } = await show('/connection')
      await user.click(await screen.findByRole('radio', { name: 'Manual' }))
      expect(await screen.findByRole('alert')).toHaveTextContent('This didn’t save. Try again.')
      expect(screen.getByRole('radio', { name: 'Automatic' })).toBeChecked()
    })
  })

  it('draws the last ten minutes, and says them in words', async () => {
    await show('/connection')
    const used = within((await screen.findByText('In use')).closest('li')!)
    expect(used.getByRole('img', { name: /^Ping, last 10 minutes: lowest .* ms, highest .* ms, latest 23 ms\.$/ })).toBeInTheDocument()
    expect(used.getByRole('img', { name: 'Packet loss, last 10 minutes: lowest 0 %, highest 0 %, latest 0 %.' })).toBeInTheDocument()
    expect(used.getByRole('img', { name: /^Traffic, last 10 minutes: .*latest 1\.2 Mbps\.$/ })).toBeInTheDocument()
    const backup = within(screen.getByText('Ready as backup').closest('li')!)
    expect(backup.getByRole('img', { name: /^Packet loss, last 10 minutes: .*latest 2\.4 %\.$/ })).toBeInTheDocument()
  })

  it.each([
    ['testing', 'Connecting…'],
    ['connecting', 'Connecting…'],
    ['offline', 'Can’t reach our locations'],
    ['no_locations', 'No locations to connect to'],
  ] as const)('shows one steady message, not the locations it is trying, while %s', async (scenario, title) => {
    await show('/connection', scenario)
    const main = within(screen.getByRole('main'))
    expect(await main.findByText(title)).toBeInTheDocument()
    expect(main.queryByRole('region', { name: 'Locations' })).toBeNull()
    expect(main.queryByText(/Amsterdam|Frankfurt/, { selector: '.place strong' })).toBeNull()
    expect(main.queryByText(/Ping unknown/)).toBeNull()
  })

  it('leaves out a backup that does not answer, and does not call everything fine while offline', async () => {
    const { unmount } = await show('/connection', 'backup_route')
    const box = await group('Locations')
    expect((await within(box).findAllByRole('listitem')).map((li) => li.textContent)).toEqual([
      'FrankfurtIn useTraffic0.5 MbpsPacket loss6.0 %Ping31 ms',
    ])
    unmount()
    await show('/connection', 'offline')
    expect(await screen.findByText('No problems found on this computer')).toBeInTheDocument()
  })

  it('lists only real problems, with plain fixes and the details folded away', async () => {
    await show('/connection', 'problems')
    const box = await group('Problems')
    expect(await within(box).findByText('The game for cozy-otter isn’t answering')).toBeInTheDocument()
    expect(within(box).getAllByRole('listitem')).toHaveLength(1)
    expect(within(box).getAllByText('Details')).toHaveLength(1)
  })

  it('says when all is well and checks again on request', async () => {
    const { user } = await show('/connection')
    expect(await screen.findByText('No problems found')).toBeInTheDocument()
    const runs = () => calls.filter((c) => c.path === '/local/v1/doctor').length
    const before = runs()
    await user.click(screen.getByRole('button', { name: 'Check again' }))
    await waitFor(() => expect(runs()).toBe(before + 1))
  })

  it('shows the latest activity, and all of it on request', async () => {
    const { user } = await show('/connection')
    const box = await group('Recent activity')
    expect(await within(box).findByText('Switched from Frankfurt to Amsterdam. Players waited 0.9 seconds.')).toBeInTheDocument()
    expect(within(box).getAllByRole('listitem')[0]).toHaveTextContent('brave-heron added.')
    expect(within(box).queryByText('The host app started.')).toBeNull()
    await user.click(within(box).getByRole('button', { name: 'Show all' }))
    expect(within(box).getAllByRole('listitem').at(-1)).toHaveTextContent('The host app started.')
  })
})

describe('settings', () => {
  it('shows where the settings file is', async () => {
    await show('/settings')
    expect(screen.getByText('/home/sam/.config/overlobby/agent.toml')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Copy file path' })).toBeInTheDocument()
  })

  it('is dark by default and keeps the theme the host picks', async () => {
    const { user } = await show('/settings')
    expect(document.documentElement.dataset.theme ?? 'dark').toBe('dark')
    const theme = screen.getByRole('group', { name: 'Theme' })
    expect(within(theme).getByRole('radio', { name: 'Dark' })).toBeChecked()
    await user.click(within(theme).getByRole('radio', { name: 'Light' }))
    expect(document.documentElement.dataset.theme).toBe('light')
    await user.click(within(theme).getByRole('radio', { name: 'Match device' }))
    expect(document.documentElement.dataset.theme).toBe('system')
    // Not a cookie: on 127.0.0.1 every local port would see it.
    expect(localStorage.getItem('overlobby.theme')).toBe('system')
    expect(document.cookie).not.toContain('theme')
    document.documentElement.dataset.theme = 'dark'
  })
})

describe('gate', () => {
  it('asks for a fresh link without a token', async () => {
    await renderApp('/', { token: false })
    expect(await screen.findByRole('heading', { level: 1, name: 'Open this page from the host app' })).toBeInTheDocument()
    expect(screen.getByText('overlobby open')).toBeInTheDocument()
    expect(screen.queryByRole('navigation', { name: 'Main' })).toBeNull()
    expect(calls.filter((c) => c.path.startsWith('/local/v1/status'))).toEqual([])
  })

  it('says the host app stopped, and recovers by itself', async () => {
    agent.stopped = true
    await renderApp('/')
    expect(await screen.findByRole('heading', { level: 1, name: 'The host app isn’t running' })).toBeInTheDocument()
    expect(screen.getByRole('alert')).toHaveTextContent('Players can’t join until it runs again.')
    agent.stopped = false
    expect(await screen.findByRole('heading', { level: 1, name: 'Overview' }, { timeout: 4000 })).toBeInTheDocument()
  })

  it('keeps what was typed while the host app is away', async () => {
    const { user, queryClient } = await show('/settings')
    await user.click(screen.getByRole('button', { name: 'Report a bug' }))
    await user.type(screen.getByLabelText('What went wrong?'), 'Half a report')
    const poll = () => act(() => queryClient.refetchQueries({ queryKey: ['status'] }))

    agent.stopped = true
    await poll()
    expect(await screen.findByRole('heading', { level: 1, name: 'The host app isn’t running' })).toBeInTheDocument()
    expect(screen.getByLabelText('What went wrong?')).toHaveValue('Half a report')

    agent.stopped = false
    const handle = agent.handle.bind(agent)
    agent.handle = (req) => (req.path === '/local/v1/status' ? { status: 500, body: { error: { code: 'internal', message: 'x' } } } : handle(req))
    await poll()
    expect(await screen.findByRole('heading', { level: 1, name: 'This didn’t load' })).toBeInTheDocument()

    agent.handle = handle
    await user.click(screen.getByRole('button', { name: 'Try again' }))
    await waitFor(() => expect(screen.queryByRole('heading', { level: 1, name: 'This didn’t load' })).toBeNull())
    expect(screen.getByLabelText('What went wrong?')).toHaveValue('Half a report')
  })

  it('offers to try a link again when the host app did not answer it', async () => {
    agent.stopped = true
    history.replaceState(null, '', `/#ticket=${MOCK_TICKET}`)
    const { user } = await renderApp('/', { token: false })
    expect(await screen.findByRole('heading', { level: 1, name: 'This didn’t load' })).toBeInTheDocument()
    expect(screen.queryByText('This link was already used')).toBeNull()
    agent.stopped = false
    await user.click(screen.getByRole('button', { name: 'Try again' }))
    expect(await screen.findByRole('heading', { level: 1, name: 'Overview' })).toBeInTheDocument()
  })

  it('shows the no-answer screen, with a reload, when a screen fails to draw', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {})
    const Boom = () => {
      throw new Error('boom')
    }
    const reload = vi.fn()
    render(
      <ErrorBoundary reload={reload}>
        <Boom />
      </ErrorBoundary>,
    )
    expect(screen.getByRole('heading', { level: 1, name: 'This didn’t load' })).toBeInTheDocument()
    await userEvent.setup().click(screen.getByRole('button', { name: 'Try again' }))
    expect(reload).toHaveBeenCalled()
    vi.restoreAllMocks()
  })

  it('draws boost readings with a step of zero', async () => {
    const handle = agent.handle.bind(agent)
    agent.handle = (req) => {
      const r = handle(req)
      if (req.path !== '/local/v1/status') return r
      const st = structuredClone(r.body as Status)
      if (st.boost?.way) st.boost.way.history.step_s = 0
      return { ...r, body: st }
    }
    await show('/boost', 'live_route')
    expect(await screen.findByText('Download')).toBeInTheDocument()
  })

  it('goes to the overview from an address it doesn’t know', async () => {
    await show('/nope')
    expect(await screen.findByRole('heading', { level: 1, name: 'Overview' })).toBeInTheDocument()
  })
})

describe('words on every screen', () => {
  it.each(SCENARIOS)('%s: no jargon anywhere', async (scenario) => {
    for (const path of ['/', '/games', '/games/1042', '/connection', '/boost', '/settings']) {
      const { unmount } = await show(path, scenario)
      await waitFor(() => expect(document.querySelector('.loading')).toBeNull())
      expect(visibleText(), `${scenario} ${path}`).not.toMatch(BANNED)
      unmount()
    }
  })
})

describe('bug reports', () => {
  it('sends what was typed, with the screen before Settings', async () => {
    const { user } = await show('/connection')
    await user.click(screen.getByRole('link', { name: /Settings$/ }))
    await user.click(screen.getByRole('button', { name: 'Report a bug' }))
    const dialog = screen.getByRole('dialog', { name: 'Report a bug' })
    const field = within(dialog).getByLabelText('What went wrong?')
    expect(field).toHaveFocus()
    expect(visibleText()).not.toMatch(BANNED)
    await user.click(within(dialog).getByRole('button', { name: 'Send report' }))
    expect(within(dialog).getByRole('alert')).toHaveTextContent('Say what went wrong first.')
    expect(calls.filter((c) => c.path === '/local/v1/bug-report')).toHaveLength(0)

    await user.type(field, 'Friends get kicked')
    await user.click(within(dialog).getByRole('button', { name: 'Send report' }))
    expect(await screen.findByRole('heading', { name: 'Report sent' })).toHaveFocus()
    expect(JSON.parse(calls.find((c) => c.path === '/local/v1/bug-report')!.body)).toEqual({ message: 'Friends get kicked', page: '/connection' })
    await user.click(screen.getByRole('button', { name: 'Close' }))
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Report a bug' }))
    expect(screen.getByLabelText('What went wrong?')).toHaveValue('')
  })

  it('keeps the text when it could not be sent', async () => {
    const { user } = await show('/settings', 'offline')
    await user.click(screen.getByRole('button', { name: 'Report a bug' }))
    await user.type(screen.getByLabelText('What went wrong?'), 'It is offline')
    await user.click(screen.getByRole('button', { name: 'Send report' }))
    expect(await screen.findByText('We can’t reach our servers. Check your internet, then try again.')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Cancel' }))
    await user.click(screen.getByRole('button', { name: 'Report a bug' }))
    expect(screen.getByLabelText('What went wrong?')).toHaveValue('It is offline')
  })

  it('works before this computer is paired', async () => {
    const { user } = await show('/', 'not_set_up')
    await user.click(screen.getByRole('button', { name: 'Report a bug' }))
    expect(screen.getByRole('dialog', { name: 'Report a bug' })).toBeInTheDocument()
  })
})

describe('recent players', () => {
  it('lists them, and marks who is banned on the website', async () => {
    const { user } = await show('/games/1042')
    const recent = await screen.findByRole('list', { name: 'Recent players' })
    expect(within(recent).getAllByRole('listitem')).toHaveLength(8)
    await user.click(screen.getByRole('button', { name: 'Show more' }))
    await waitFor(() => expect(within(recent).getAllByRole('listitem')).toHaveLength(10))
    expect(within(recent).getByText('Banned').closest('li')).toHaveTextContent('203.0.113.146')
  })
})

describe('when the host app is slow or a session ends', () => {
  it('says the host app isn’t answering, without calling it stopped', async () => {
    agent.busy = true
    await renderApp('/')
    expect(await screen.findByRole('heading', { level: 1, name: 'The host app isn’t answering' })).toBeInTheDocument()
    expect(screen.getByRole('alert')).toHaveTextContent('We can’t tell if players can join.')
    expect(screen.queryByText(/isn’t running/)).toBeNull()
    agent.busy = false
    expect(await screen.findByRole('heading', { level: 1, name: 'Overview' }, { timeout: 4000 })).toBeInTheDocument()
  })

  it('starts afresh with a new link: nothing from the session before', async () => {
    const { queryClient } = await show('/connection')
    await waitFor(() => expect(queryClient.getQueryData(['events'])).toBeDefined())
    agent.sessions.clear()
    await act(() => queryClient.refetchQueries({ queryKey: ['status'] }))
    expect(await screen.findByRole('heading', { level: 1, name: 'Open this page again' })).toBeInTheDocument()
    expect(queryClient.getQueryData(['events'])).toBeDefined()

    const atOk: (string | undefined)[] = []
    const { subscribeAccess, getAccess } = await import('./api/client.ts')
    const stop = subscribeAccess(() => {
      if (getAccess() === 'ok') atOk.push(queryClient.getQueryState(['status'])?.status, String(queryClient.getQueryData(['events']) === undefined))
    })
    window.location.hash = `#ticket=${MOCK_TICKET}`
    window.dispatchEvent(new HashChangeEvent('hashchange'))
    expect(await screen.findByRole('heading', { level: 1, name: 'Connection' })).toBeInTheDocument()
    stop()
    // When the page shows it is in, the old error and events are gone.
    expect(atOk).toEqual(['pending', 'true'])
    expect(screen.queryByRole('heading', { name: 'This didn’t load' })).toBeNull()
  })

  it('reminds the Windows app now and then that it needs a link', async () => {
    const postMessage = vi.fn()
    window.ipc = { postMessage }
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] })
    try {
      const { unmount } = await renderApp('/', { token: false })
      expect(screen.getByRole('heading', { level: 1, name: 'Open this page from the host app' })).toBeInTheDocument()
      expect(postMessage).not.toHaveBeenCalled()
      vi.advanceTimersByTime(14_000)
      expect(postMessage).not.toHaveBeenCalled()
      vi.advanceTimersByTime(1_000)
      expect(postMessage).toHaveBeenCalledTimes(1)
      expect(postMessage).toHaveBeenCalledWith('expired')
      vi.advanceTimersByTime(15_000)
      expect(postMessage).toHaveBeenCalledTimes(2)
      unmount()
      vi.advanceTimersByTime(60_000)
      expect(postMessage).toHaveBeenCalledTimes(2)
    } finally {
      delete window.ipc
    }
  })
})

describe('fixed after review', () => {
  it('lists what a bug report carries, and nothing it doesn’t', async () => {
    const { user, unmount } = await show('/settings')
    await user.click(screen.getByRole('button', { name: 'Report a bug' }))
    const sent = within(screen.getByRole('dialog', { name: 'Report a bug' })).getAllByRole('listitem').map((l) => l.textContent)
    expect(sent).toContain('the checks under Connection')
    expect(sent).toContain('how many play, their ping and IP addresses')
    expect(sent.some((l) => /activity/.test(l ?? ''))).toBe(true)
    expect(sent.some((l) => /^Boost’s log/.test(l ?? ''))).toBe(true)
    unmount()

    const handle = agent.handle.bind(agent)
    agent.handle = (req) => {
      const r = handle(req)
      return req.path === '/local/v1/status' && r.status === 200 ? { ...r, body: { ...(r.body as Status), boost: null } } : r
    }
    const again = await show('/settings')
    await again.user.click(screen.getByRole('button', { name: 'Report a bug' }))
    const without = within(screen.getByRole('dialog', { name: 'Report a bug' })).getAllByRole('listitem').map((l) => l.textContent)
    expect(without.some((l) => /Boost/.test(l ?? ''))).toBe(false)
  })

  it('follows the bug report dialog when the browser closes it', async () => {
    const { user } = await show('/settings')
    await user.click(screen.getByRole('button', { name: 'Report a bug' }))
    await user.type(screen.getByLabelText('What went wrong?'), 'Half')
    act(() => {
      screen.getByRole('dialog').dispatchEvent(new Event('close'))
    })
    expect(screen.queryByRole('dialog')).toBeNull()
    await user.click(screen.getByRole('button', { name: 'Report a bug' }))
    expect(screen.getByLabelText('What went wrong?')).toHaveValue('Half')
  })

  it('keeps “Update to” after an update didn’t start', async () => {
    agent.update = { ready: '0.5.0' }
    agent.readOnly = true
    const { user } = await show('/settings')
    await user.click(await screen.findByRole('button', { name: 'Update to 0.5.0' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('The update didn’t start. Try again.')
    agent.readOnly = false
    await user.click(screen.getByRole('button', { name: 'Update to 0.5.0' }))
    await screen.findByText('Updating…')
  })

  it('forgets a failed “Fix it” once the port was changed another way', async () => {
    agent.readOnly = true
    const handle = agent.handle.bind(agent)
    // The server still doesn't answer on the new port.
    agent.handle = (req) => {
      const r = handle(req)
      if (req.path !== '/local/v1/servers' || r.status !== 200) return r
      const body = structuredClone(r.body) as { servers: Record<string, unknown>[] }
      for (const s of body.servers) if (s.id === '1043') Object.assign(s, { state: 'game_server_off', problem: 'game_server_not_answering', server_running: false })
      return { ...r, body }
    }
    const { user } = await show('/games/1043', 'wrong_port')
    const fix = await screen.findByRole('region', { name: 'Can players join?' })
    await user.click(await within(fix).findByRole('button', { name: 'Fix it' }))
    expect(await within(fix).findByRole('alert')).toHaveTextContent('isn’t allowed to change its settings file here')
    agent.readOnly = false
    await user.click(within(fix).getByRole('button', { name: 'Change port' }))
    const input = screen.getByRole('textbox', { name: 'Port your server uses' })
    await user.clear(input)
    await user.type(input, '7790{Enter}')
    expect(await within(fix).findByRole('button', { name: 'Fix it' })).toBeInTheDocument()
    expect(within(fix).queryByRole('alert')).toBeNull()
  })

  it('says “No answer” only for a location that didn’t answer', async () => {
    agent.locations = { automatic: false, primary: 3, backup: 4 }
    const handle = agent.handle.bind(agent)
    agent.handle = (req) => {
      const r = handle(req)
      if (req.path !== '/local/v1/connections') return r
      const c = structuredClone(r.body as { locations: { id: number; state: string; ping_ms: number | null }[] })
      c.locations.push({ ...c.locations.find((l) => l.id === 5)!, id: 6, name: 'tyo1', state: 'measuring', ping_ms: null } as (typeof c.locations)[number])
      return { ...r, body: c }
    }
    const { user } = await show('/connection', 'worldwide')
    await user.click(await screen.findByRole('button', { name: /^Backup location / }))
    const options = within(screen.getByRole('listbox')).getAllByRole('option').map((o) => o.textContent)
    expect(options).toContain('SingaporeNo answer')
    expect(options.some((o) => o?.endsWith('Unknown'))).toBe(true)
  })

  it('draws a short player ping history at the right of ten minutes, not across the whole graph', async () => {
    const handle = agent.handle.bind(agent)
    agent.handle = (req) => {
      const r = handle(req)
      if (req.path !== '/local/v1/servers' || r.status !== 200) return r
      const body = structuredClone(r.body) as { servers: { players: { history_ms: (number | null)[] }[] | null }[] }
      for (const s of body.servers) for (const p of s.players ?? []) if (p.history_ms.length) p.history_ms = [70, 80, 90]
      return { ...r, body }
    }
    await show('/games/1042', 'live_route')
    const graph = await screen.findByRole('img', { name: /^Ping of Player 2 to Amsterdam, last 10 minutes/ })
    const line = graph.querySelector('.trend__line')!.getAttribute('d')!
    // Three readings, every 10 seconds: the last 20 seconds of ten minutes.
    expect(Number(/^M([\d.]+),/.exec(line)![1])).toBeGreaterThan(95)
  })

  it('stops offering more recent players where the host app gives no more', async () => {
    const handle = agent.handle.bind(agent)
    agent.handle = (req) => {
      if (!req.path.startsWith('/local/v1/servers/players')) return handle(req)
      const limit = Number(new URL(req.path, 'http://x').searchParams.get('limit'))
      const n = Math.min(limit, 200)
      const visits = Array.from({ length: n }, (_, i) => ({ ip: `198.51.100.${i % 250}`, from_unix_s: 1_700_000_000 - i * 60, to_unix_s: 1_700_000_030 - i * 60, playing: false, banned: false }))
      return { status: 200, body: { days: 7, total: 500, visits } }
    }
    const { user } = await show('/games/1042')
    const recent = await screen.findByRole('list', { name: 'Recent players' })
    for (const n of [58, 108, 158, 200]) {
      await user.click(screen.getByRole('button', { name: 'Show more' }))
      await waitFor(() => expect(within(recent).getAllByRole('listitem')).toHaveLength(n))
    }
    expect(screen.queryByRole('button', { name: 'Show more' })).toBeNull()
  })
})
