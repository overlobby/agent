#!/usr/bin/env node
// Checks the build output (dist/) before the agent embeds it. The agent
// serves this page under a CSP that allows nothing from other hosts and no
// inline code, so this fails the build on:
//   - a file of a kind not in TYPES (each is read and checked, or is a picture
//     format that cannot carry a URL the browser follows);
//   - an absolute URL in a text file (HTML, JS, CSS, SVG), other than the
//     known strings that are never fetched (ALLOWED), or a protocol-relative
//     one ("//host/...") in markup, CSS or a JS string;
//   - a data: URL in CSS or SVG (the CSP allows no data: images);
//   - an index.html with anything but one module script and one stylesheet
//     from this build, or with inline script or on*= handlers;
//   - anything from the mock agent (mock/api.ts): its /__mock/ controls, or
//     its token or ticket, which would mean the mock was bundled.
// The app has no fonts of its own: it uses the system's.
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { extname, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const dist = resolve(fileURLToPath(new URL('../dist', import.meta.url)))

/** What may be in dist/, and whether it is text to check. */
const TYPES = { '.html': 'text', '.js': 'text', '.css': 'text', '.svg': 'text', '.webp': 'picture', '.png': 'picture' }

const ALLOWED = [
  /^http:\/\/www\.w3\.org\/(1998\/Math\/MathML|2000\/svg|1999\/xlink|XML\/1998\/namespace)$/,
  /^https:\/\/react\.dev\/errors\/$/,
  // react-router: a base for parsing relative URLs (`new URL(path, 'http://localhost')`), never fetched.
  /^http:\/\/localhost$/,
  // react-router: a documentation link inside a warning message, never fetched.
  /^https:\/\/reactrouter\.com\/en\/main\/routers\/picking-a-router\.$/,
]

/** The mock's own strings (MOCK_TOKEN and MOCK_TICKET in mock/api.ts, and its controls' paths). */
const MOCK = ['__mock', 'a'.repeat(64), 'f'.repeat(64)]

const files = []
const walk = (dir) => {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name)
    if (statSync(p).isDirectory()) walk(p)
    else files.push(p)
  }
}
walk(dist)

const bad = []
const at = (file) => relative(dist, file)
for (const file of files) {
  const kind = TYPES[extname(file).toLowerCase()]
  if (!kind) {
    bad.push(`${at(file)}: a kind of file this check does not know`)
    continue
  }
  if (kind !== 'text') continue
  const text = readFileSync(file, 'utf8')
  for (const m of text.matchAll(/\b(?:https?|wss?|ftp):\/\/[^\s"'`)<>\\]+/gi)) {
    if (!ALLOWED.some((re) => re.test(m[0]))) bad.push(`${at(file)}: ${m[0]}`)
  }
  // Protocol-relative: in markup or CSS (src="//x", url(//x)), and as a JS string ("//x.y/...").
  for (const m of text.matchAll(/(?:src|href|action|url)\s*(?:\(|=)\s*["']?\/\/[a-z0-9.-]+/gi)) bad.push(`${at(file)}: ${m[0]}`)
  if (file.endsWith('.js')) {
    for (const m of text.matchAll(/["'`]\/\/[a-z0-9-]+(?:\.[a-z0-9-]+)+(?:[/:?#][^"'`]*)?["'`]/gi)) bad.push(`${at(file)}: ${m[0]}`)
  }
  if (/\.(css|svg)$/.test(file) && /\bdata:/i.test(text)) bad.push(`${at(file)}: a data: URL`)
  for (const m of MOCK) if (text.includes(m)) bad.push(`${at(file)}: the mock's ${m.length > 8 ? `${m.slice(0, 4)}… (its token or ticket)` : m}`)
}

// index.html: what Vite writes, and nothing else.
const html = readFileSync(join(dist, 'index.html'), 'utf8')
const scripts = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)]
const moduleScripts = scripts.filter(([, attrs, body]) => /\btype="module"/.test(attrs) && /\bsrc="\/assets\/[^"]+\.js"/.test(attrs) && body.trim() === '')
if (scripts.length !== 1 || moduleScripts.length !== 1) bad.push(`index.html: ${scripts.length} scripts; one module script from /assets/ and no inline script`)
const sheets = [...html.matchAll(/<link\b[^>]*\brel="stylesheet"[^>]*>/gi)]
if (sheets.length !== 1 || !/\bhref="\/assets\/[^"]+\.css"/.test(sheets[0][0])) bad.push(`index.html: ${sheets.length} stylesheets; one from /assets/`)
if (/<style\b/i.test(html)) bad.push('index.html: an inline <style>')
for (const m of html.matchAll(/<[^>]*\s(on[a-z]+)\s*=/gi)) bad.push(`index.html: an ${m[1]}= handler`)

if (bad.length > 0) {
  console.error('The build output breaks the rules of the agent’s page (scripts/check-dist.mjs):')
  for (const b of bad) console.error(`  ${b}`)
  process.exit(1)
}
console.log(`check-dist: ${files.length} files; no external URLs, no inline code.`)
