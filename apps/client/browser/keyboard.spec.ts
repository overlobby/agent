import type { Locator, Page } from '@playwright/test'
import { expect, link, test } from './fixtures.ts'

// Keyboard-only use, visible focus, focus after route and step changes,
// reduced motion and small windows: what axe cannot check.

async function tabTo(target: Locator, max = 40) {
  const p = target.page()
  for (let i = 0; i < max; i++) {
    if (await target.evaluate((el) => el === document.activeElement)) return
    await p.keyboard.press('Tab')
  }
  await expect(target, 'reachable with Tab').toBeFocused()
}

/** The focused element shows a focus ring of at least 2 px and is on screen. */
async function expectVisibleFocus(p: Page) {
  const f = await p.evaluate(() => {
    const el = document.activeElement as HTMLElement
    const s = getComputedStyle(el)
    const r = el.getBoundingClientRect()
    return {
      what: `${el.tagName} ${el.textContent?.trim().slice(0, 40)}`,
      outline: s.outlineStyle !== 'none' && parseFloat(s.outlineWidth) >= 2,
      onScreen: r.width > 0 && r.height > 0 && r.bottom > 0 && r.right > 0 && r.top < innerHeight && r.left < innerWidth,
    }
  })
  expect(f, `visible focus on ${f.what}`).toMatchObject({ outline: true, onScreen: true })
}

test.beforeEach(async ({ request }) => {
  await request.post('/__mock/start')
})

test('every control in the shell is reachable and shows focus', async ({ page, request, context }) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write'])
  await request.post('/__mock/scenario', { data: { scenario: 'online' } })
  await page.goto(await link(page))
  await expect(page.getByRole('heading', { level: 1, name: 'Overview' })).toBeVisible()
  for (const name of ['Overview', 'Games', 'Connection', 'Boost', 'Settings']) {
    const link = page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name })
    await tabTo(link)
    await expectVisibleFocus(page)
  }
  await page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: 'Games' }).click()
  for (const name of ['Add on website', 'cozy-otter']) await tabTo(page.getByRole('main').getByRole('link', { name }))
  // A game's focus ring goes around its whole row.
  expect(await page.evaluate(() => getComputedStyle(document.activeElement!, '::after').outlineStyle)).toBe('solid')
  const copy = page.getByRole('button', { name: 'Copy address of cozy-otter' })
  await tabTo(copy)
  await expectVisibleFocus(page)
  await page.keyboard.press('Enter')
  await expect(page.getByRole('button', { name: 'Copied' })).toBeFocused()
})

test('moving between screens puts focus on the new heading', async ({ page, request }) => {
  await request.post('/__mock/scenario', { data: { scenario: 'online' } })
  await page.goto(await link(page))
  await expect(page.getByRole('heading', { level: 1 })).toBeVisible()
  const nav = page.getByRole('navigation', { name: 'Main' })
  for (const [name, heading] of [
    ['Connection', 'Connection'],
    ['Boost', 'Boost'],
    ['Settings', 'Settings'],
    ['Games', 'Games'],
  ]) {
    await tabTo(nav.getByRole('link', { name }))
    await page.keyboard.press('Enter')
    await expect(page.getByRole('heading', { level: 1, name: heading })).toBeFocused()
    await expect(nav.getByRole('link', { name })).toHaveAttribute('aria-current', 'page')
  }
})

test('setup works with the keyboard alone', async ({ page, request, context }) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write'])
  await request.post('/__mock/scenario', { data: { scenario: 'not_set_up' } })
  await page.goto(await link(page))
  await tabTo(page.getByRole('button', { name: 'Pair this computer' }))
  await page.keyboard.press('Enter')
  await expect(page.getByRole('heading', { level: 1, name: 'Press Pair in your browser' })).toBeFocused()
  await tabTo(page.getByRole('link', { name: 'Open the page again' }))
  await expectVisibleFocus(page)
  await tabTo(page.getByRole('button', { name: 'Copy code' }))
  await page.keyboard.press('Space')
  await expect(page.getByRole('button', { name: 'Copied' })).toBeFocused()
  await expect(page.getByText('Copied to your clipboard.')).toBeAttached()
  await request.post('/__mock/claim', { data: { state: 'approved' } })
  await expect(page.getByRole('navigation', { name: 'Main' })).toBeVisible()
})

/** The longest animation or transition anywhere on the page, in ms. */
async function longestMotion(p: Page) {
  return p.evaluate(() => {
    const ms = (v: string) => Math.max(...v.split(',').map((x) => parseFloat(x) * (x.trim().endsWith('ms') ? 1 : 1000)))
    let max = 0
    for (const el of document.querySelectorAll('*')) {
      const s = getComputedStyle(el)
      if (s.animationName !== 'none') max = Math.max(max, ms(s.animationDuration))
      max = Math.max(max, ms(s.transitionDuration))
    }
    return max
  })
}

test('reduced motion stops the spinner', async ({ page, request }) => {
  await page.emulateMedia({ reducedMotion: 'reduce' })
  await request.post('/__mock/scenario', { data: { scenario: 'not_set_up' } })
  await page.goto(await link(page))
  await page.getByRole('button', { name: 'Pair this computer' }).click()
  await expect(page.locator('.waiting .spinner')).toBeVisible()
  expect(await longestMotion(page)).toBeLessThan(1)
})

test('works in a 360 px window with zoom', async ({ page, request }) => {
  await page.setViewportSize({ width: 360, height: 640 })
  await request.post('/__mock/scenario', { data: { scenario: 'online' } })
  await page.goto(await link(page))
  await expect(page.getByRole('heading', { level: 1 })).toBeVisible()
  // The sidebar becomes a rail of icons; every item stays visible.
  for (const name of ['Overview', 'Games', 'Connection', 'Boost', 'Settings']) {
    await expect(page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name })).toBeInViewport()
  }
  // Text at 200%: still no sideways scrolling.
  await page.evaluate(() => (document.documentElement.style.fontSize = '200%'))
  const wide = await page.evaluate(() => {
    const pane = document.querySelector('.scroll')!
    return pane.scrollWidth > pane.clientWidth
  })
  expect(wide).toBe(false)
})
