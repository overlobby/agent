import type { APIRequestContext, Page } from '@playwright/test'
import { expect, expectNoAxeViolations, expectReflow, link, shot, test } from './fixtures.ts'

// Every screen and state of the built app, served with the agent's
// security headers by the mock local server: axe at desktop and phone
// widths, reflow at 360 px, and a screenshot of each.

const WIDTHS = [1280, 390] as const

async function scenario(request: APIRequestContext, name: string) {
  expect((await request.post('/__mock/scenario', { data: { scenario: name } })).status()).toBe(204)
  expect((await request.post('/__mock/start')).status()).toBe(204)
}

/** Opens the app the way `overlobby open` does, then goes to `path`. */
async function open(page: Page, path = '/') {
  await page.goto(await link(page))
  await expect(page.getByRole('heading', { level: 1 })).toBeVisible()
  if (path !== '/') await page.goto(path)
  await expect(page.getByRole('heading', { level: 1 })).toBeVisible()
  await expect(page.locator('.loading')).toHaveCount(0)
}

/** Night is the default; Daylight is the host's choice in Settings (data-theme on <html>). */
async function setTheme(page: Page, theme: 'dark' | 'light') {
  await page.evaluate((t) => (document.documentElement.dataset.theme = t), theme)
}

const LIGHT_SHOTS = new Set(['overview', 'servers', 'game-live_route-1042', 'connection', 'settings', 'setup-2-code', 'servers-offline', 'stopped'])

async function check(page: Page, name: string) {
  for (const width of WIDTHS) {
    await page.setViewportSize({ width, height: 800 })
    await expectNoAxeViolations(page, `${name} at ${width}`)
    await expectReflow(page, `${name} at ${width}`)
    await shot(page, name)
  }
  for (const width of [360, 320]) {
    await page.setViewportSize({ width, height: 740 })
    await expectReflow(page, `${name} at ${width}`)
  }
  // The light theme must pass the same contrast checks, at both widths.
  await setTheme(page, 'light')
  for (const width of WIDTHS) {
    await page.setViewportSize({ width, height: 800 })
    await expectNoAxeViolations(page, `${name} in the light theme at ${width}`)
    if (LIGHT_SHOTS.has(name)) await shot(page, `${name}-light`)
  }
  await setTheme(page, 'dark')
  await page.setViewportSize({ width: 1280, height: 800 })
}

const SCREENS = [
  ['overview', '/', 'Overview'],
  ['servers', '/games', 'Games'],
  ['game', '/games/1042', 'cozy-otter'],
  ['connection', '/connection', 'Connection'],
  ['boost', '/boost', 'Boost'],
  ['settings', '/settings', 'Settings'],
] as const

test.describe('online', () => {
  for (const [name, path, heading] of SCREENS) {
    test(name, async ({ page, request }) => {
      await scenario(request, 'online')
      await open(page, path)
      await expect(page.getByRole('heading', { level: 1, name: heading })).toBeVisible()
      await check(page, name)
    })
  }
})

test('boost location', async ({ page, request }) => {
  await scenario(request, 'live_route')
  await open(page, '/boost')
  await page.getByRole('button', { name: 'Location Automatic' }).click()
  await expect(page.getByRole('option', { name: /Madrid/ })).toBeInViewport()
  await check(page, 'boost-location')
  await page.getByRole('option', { name: /Madrid/ }).click()
  await expect(page.getByText('Used the next time you join a game.')).toBeVisible()
  await check(page, 'boost-location-chosen')
})

test('report a bug', async ({ page, request }) => {
  await scenario(request, 'online')
  await open(page, '/settings')
  const button = page.getByRole('button', { name: 'Report a bug' })
  await button.click()
  await expect(page.getByLabel('What went wrong?')).toBeFocused()
  await check(page, 'report-bug')
  await page.keyboard.press('Escape')
  await expect(page.getByRole('dialog')).toHaveCount(0)
  await expect(button).toBeFocused()
  await button.click()
  await page.getByLabel('What went wrong?').fill('Friends get kicked')
  await page.getByRole('button', { name: 'Send report' }).click()
  await expect(page.getByRole('heading', { name: 'Report sent' })).toBeFocused()
  await check(page, 'report-bug-sent')
})

test.describe('states', () => {
  // live_route and backup_route are test data for what the host app can't measure yet (mock/fixtures.ts).
  for (const s of ['connecting', 'offline', 'problems', 'no_servers', 'waiting_for_network', 'live_route', 'backup_route']) {
    test(`servers: ${s}`, async ({ page, request }) => {
      await scenario(request, s)
      await open(page, '/games')
      // With no games yet, one that is running is offered instead of a list.
      await expect(s === 'no_servers' ? page.getByText('looks like it’s running') : page.getByRole('heading', { level: 2 }).first()).toBeVisible()
      await check(page, `servers-${s}`)
    })
  }

  for (const s of ['offline', 'problems', 'no_servers']) {
    test(`overview: ${s}`, async ({ page, request }) => {
      await scenario(request, s)
      await open(page)
      await expect(page.getByRole('link', { name: /^Playing now/ })).toBeVisible()
      await check(page, `overview-${s}`)
    })
  }

  for (const [s, id] of [['live_route', 1042], ['backup_route', 1042], ['problems', 1042], ['problems', 1044], ['wrong_port', 1043], ['offline', 1042], ['online', 9]] as const) {
    test(`game: ${s} ${id}`, async ({ page, request }) => {
      await scenario(request, s)
      await open(page, `/games/${id}`)
      if (s === 'problems') {
        await page.getByRole('button', { name: /^(Change|Set) port$/ }).first().click()
        await page.getByRole('textbox').fill('0')
        await page.getByRole('button', { name: 'Save' }).click()
        await expect(page.getByRole('alert')).toBeVisible()
      }
      await check(page, `game-${s}-${id}`)
    })
  }

  for (const s of ['offline', 'problems', 'testing', 'no_locations', 'no_servers', 'worldwide']) {
    test(`connection: ${s}`, async ({ page, request }) => {
      await scenario(request, s)
      await open(page, '/connection')
      if (s === 'problems') await page.getByText('Details').first().click()
      if (s === 'worldwide') await page.getByRole('region', { name: 'Locations' }).getByRole('button', { name: 'Show all' }).click()
      await check(page, `connection-${s}`)
    })
  }

  test('connection: locations chosen by the host', async ({ page, request }) => {
    await scenario(request, 'worldwide')
    await open(page, '/connection')
    await page.getByText('Manual', { exact: true }).click()
    const main = page.getByRole('button', { name: /^Main location/ })
    await expect(main).toBeVisible()
    await check(page, 'connection-chosen')
    await main.click()
    await expect(page.getByRole('listbox')).toBeFocused()
    await check(page, 'connection-picking')
  })

  test('setup: every step', async ({ page, request }) => {
    await scenario(request, 'not_set_up')
    await open(page)
    await expect(page.getByRole('heading', { level: 1, name: 'Set up this computer' })).toBeVisible()
    await check(page, 'setup-1-start')
    const opened: string[] = []
    page.on('popup', (p) => opened.push(p.url()))
    const popup = page.waitForEvent('popup')
    await page.getByRole('button', { name: 'Pair this computer' }).click()
    await expect(page.getByText('WDJB-MJHT')).toBeVisible()
    await (await popup).waitForURL('https://dashboard.example.gg/claim?code=WDJB-MJHT')
    await expect(page.getByRole('link', { name: 'Open the page again' })).toBeVisible()
    await check(page, 'setup-2-code')
    // The same claim opens nothing more, also after a reload.
    await page.reload()
    await expect(page.getByRole('link', { name: 'Open the page' })).toBeVisible()
    expect(opened).toHaveLength(1)
    await request.post('/__mock/claim', { data: { state: 'approved' } })
    await expect(page.getByRole('navigation', { name: 'Main' })).toBeVisible()
  })

  test('setup: failed', async ({ page, request }) => {
    await scenario(request, 'not_set_up')
    await open(page)
    await page.getByRole('button', { name: 'Pair this computer' }).click()
    await expect(page.getByText('WDJB-MJHT')).toBeVisible()
    await request.post('/__mock/claim', { data: { state: 'failed', code: 'rejected' } })
    await expect(page.getByRole('alert')).toContainText('Someone chose “Not mine: block it”')
    await check(page, 'setup-failed')
  })

  test('only the content pane scrolls', async ({ page, request }) => {
    await scenario(request, 'problems')
    await page.setViewportSize({ width: 960, height: 420 })
    await open(page, '/connection')
    await page.locator('.scroll').hover()
    await page.mouse.wheel(0, 2000)
    await expect.poll(() => page.locator('.scroll').evaluate((e) => e.scrollTop)).toBeGreaterThan(0)
    expect(await page.evaluate(() => document.scrollingElement!.scrollTop)).toBe(0)
    await expect(page.getByRole('heading', { level: 1 })).toBeInViewport()
    await expect(page.getByRole('link', { name: 'Settings' })).toBeInViewport()
  })

  test('no link', async ({ page }) => {
    await page.goto('/')
    await expect(page.getByRole('heading', { level: 1, name: 'Open this page from the host app' })).toBeVisible()
    await check(page, 'no-link')
  })

  test('used link', async ({ page, consoleLog }) => {
    await page.goto(`/#ticket=${'0'.repeat(64)}`)
    await expect(page.getByRole('heading', { level: 1, name: 'This link was already used' })).toBeVisible()
    expect(new URL(page.url()).hash).toBe('')
    await check(page, 'used-link')
    // The refused ticket's 401 is the point of this test.
    expect(consoleLog).toEqual(['error: Failed to load resource: the server responded with a status of 401 (Unauthorized)'])
    consoleLog.length = 0
  })

  test('stopped, then back', async ({ page, request, consoleLog }) => {
    await scenario(request, 'online')
    await open(page)
    await request.post('/__mock/stop')
    await expect(page.getByRole('heading', { level: 1, name: 'The host app isn’t running' })).toBeVisible()
    await check(page, 'stopped')
    await request.post('/__mock/start')
    await expect(page.getByRole('heading', { level: 1, name: 'Overview' })).toBeVisible()
    // Chromium logs each failed fetch while stopped; that is expected here.
    consoleLog.splice(0, consoleLog.length, ...consoleLog.filter((l) => !l.includes('Failed to load resource') && !l.includes('ERR_')))
  })
})

test('the token never lands in the URL or localStorage', async ({ page, request }) => {
  await scenario(request, 'online')
  await open(page)
  expect(page.url()).not.toContain('ticket')
  const stored = await page.evaluate(() => ({ local: JSON.stringify({ ...localStorage }), session: sessionStorage.getItem('overlobby.token') }))
  expect(stored.local).toBe('{}')
  expect(stored.session).toMatch(/^[0-9a-f]{64}$/)
})

test('copy gives a satisfying “Copied”', async ({ page, request, context }) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write'])
  await scenario(request, 'online')
  await open(page, '/games')
  const card = page.getByRole('listitem').filter({ has: page.getByRole('heading', { name: 'cozy-otter' }) })
  await card.getByRole('button', { name: 'Copy address of cozy-otter' }).click()
  await expect(card.getByRole('button', { name: 'Copied' })).toBeVisible()
  await expect(card.getByRole('status')).toHaveText('Copied to your clipboard.')
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe('cozy-otter.example.gg')
  await shot(page, 'servers-copied')
})

test('nothing is fetched from anywhere else, and the font is the system’s', async ({ page, request, baseURL }) => {
  const urls: string[] = []
  page.on('request', (r) => urls.push(r.url()))
  await scenario(request, 'online')
  await open(page)
  expect(urls.filter((u) => !u.startsWith(baseURL!) || u.endsWith('.woff2'))).toEqual([])
})

test('an update is ready', async ({ page, request }) => {
  await scenario(request, 'online')
  await request.post('/__mock/update', { data: { ready: '0.5.0' } })
  await open(page)
  await expect(page.getByRole('link', { name: 'Update ready' })).toBeVisible()
  await open(page, '/settings')
  await expect(page.getByRole('button', { name: 'Update to 0.5.0' })).toBeVisible()
  await check(page, 'settings-update')
})

test('dark by default; Settings switches to light and to match the device', async ({ page, request }) => {
  await scenario(request, 'online')
  await page.emulateMedia({ colorScheme: 'light' })
  await open(page, '/settings')
  const bg = () => page.evaluate(() => getComputedStyle(document.body).backgroundColor)
  const dark = await bg()
  expect(await page.evaluate(() => document.documentElement.dataset.theme)).toBe('dark')
  await page.getByText('Light', { exact: true }).click()
  const light = await bg()
  expect(light).not.toBe(dark)
  await page.getByText('Match device', { exact: true }).click()
  expect(await bg()).toBe(light)
  await page.emulateMedia({ colorScheme: 'dark' })
  expect(await bg()).toBe(dark)
  // The choice survives a reload.
  await page.reload()
  expect(await page.evaluate(() => document.documentElement.dataset.theme)).toBe('system')
})
