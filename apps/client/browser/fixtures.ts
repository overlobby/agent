import { mkdirSync } from 'node:fs'
import { join, resolve } from 'node:path'
import AxeBuilder from '@axe-core/playwright'
import { expect, test as base, type Page } from '@playwright/test'

export const MOCK_PORT = Number(process.env.CLIENT_MOCK_PORT ?? 47991)

/** Where screenshots go: $CLIENT_SHOTS_DIR, else node_modules/.tmp/client-shots. */
export const SHOTS_DIR = resolve(process.env.CLIENT_SHOTS_DIR ?? join(import.meta.dirname, '../node_modules/.tmp/client-shots'))

/**
 * Every page records its console; a test fails on an uncaught error, a
 * console error, or a Content-Security-Policy violation (which Chromium
 * reports as a console error).
 */
export const test = base.extend<{ consoleLog: string[] }>({
  consoleLog: async ({ context }, use) => {
    const lines: string[] = []
    const watch = (p: Page) => {
      p.on('console', (m) => {
        if (m.type() === 'error' || m.type() === 'warning') lines.push(`${m.type()}: ${m.text()}`)
      })
      p.on('pageerror', (e) => lines.push(`pageerror: ${e.message}`))
    }
    context.pages().forEach(watch)
    context.on('page', watch)
    // Pairing opens the website's page by itself; the mock's website isn't there.
    await context.route('https://dashboard.example.gg/**', (r) => r.fulfill({ contentType: 'text/html', body: '<!doctype html><title>Pair</title>' }))
    await use(lines)
  },
  page: async ({ page, consoleLog }, use) => {
    await use(page)
    // A stopped agent makes fetch fail; Chromium logs that as an error. Only
    // the agent spec stops it, and it clears the log when it does.
    expect(consoleLog, 'console errors, warnings or CSP violations').toEqual([])
  },
})

export { expect }

/** A link that works once, as `overlobby open` prints: the mock issues a new ticket for it. */
export async function link(page: Page): Promise<string> {
  const r = await page.request.post('/__mock/ticket')
  expect(r.status()).toBe(200)
  const { ticket } = (await r.json()) as { ticket: string }
  return `/#ticket=${ticket}`
}

export type Violation = { id: string; impact: string | null | undefined; help: string; targets: string[] }

/** axe: WCAG 2.2 A/AA plus best practices. */
export async function expectNoAxeViolations(page: Page, where: string) {
  const r = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice']).analyze()
  const v: Violation[] = r.violations.map((x) => ({ id: x.id, impact: x.impact, help: x.help, targets: x.nodes.map((n) => n.target.join(' ')) }))
  expect(v, `axe violations on ${where}`).toEqual([])
}

export async function shot(page: Page, name: string) {
  mkdirSync(SHOTS_DIR, { recursive: true })
  const w = page.viewportSize()?.width ?? 0
  await page.screenshot({ path: join(SHOTS_DIR, `${name}-${w}.png`), fullPage: true })
}

/** Nothing scrolls sideways, and no text is cut off in its box. */
export async function expectReflow(page: Page, where: string) {
  const r = await page.evaluate(() => {
    const doc = document.documentElement
    const clipped = Array.from(document.querySelectorAll<HTMLElement>('main code, main h1, main h2, main h3, main button, main a, main p'))
      .filter((el) => {
        const s = getComputedStyle(el)
        return s.overflowX !== 'visible' && el.scrollWidth > el.clientWidth + 1
      })
      .map((el) => el.textContent?.trim().slice(0, 40))
    // The page itself never scrolls, so look at the pane that does too.
    const pane = document.querySelector('.scroll, .centre') ?? doc
    return { over: Math.max(doc.scrollWidth - doc.clientWidth, pane.scrollWidth - pane.clientWidth), clipped }
  })
  expect(r.over, `${where}: wider than the window`).toBeLessThanOrEqual(0)
  expect(r.clipped, `${where}: clipped text`).toEqual([])
}
