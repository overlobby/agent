import { useEffect, type ReactNode } from 'react'
import { BrandMark } from '../ui/index.ts'
import { ASK_AGAIN_MS, askAppForLink, type Access } from '../api/client.ts'
import { BUSY } from '../words.ts'
import { Button, Spinner } from './bits.tsx'

/** The whole window for one thing: pairing, or a reason the app can't be shown. */
export function Centre({ title, children, mark = true }: { title: string; children: ReactNode; mark?: boolean }) {
  useEffect(() => {
    document.title = `${title} · Overlobby`
  }, [title])
  return (
    <main className="centre">
      <div className="centre__in">
        {mark ? <BrandMark size={56} /> : null}
        <h1 tabIndex={-1}>{title}</h1>
        {children}
      </div>
    </main>
  )
}

export function Loading() {
  return (
    <main className="centre loading">
      <p className="sr" role="status">
        Loading the host app…
      </p>
      <Spinner />
    </main>
  )
}

export function NoAnswer({ retry }: { retry: () => void }) {
  return (
    <Centre title="This didn’t load">
      <p role="alert">Try again. If it keeps happening, restart the host app.</p>
      <Button look="primary" onClick={retry}>
        Try again
      </Button>
    </Centre>
  )
}

/** The page has no access token: it must be opened through `overlobby open`. */
export function NeedsLink({ access }: { access: Exclude<Access, 'ok' | 'no_answer' | 'loading'> }) {
  // The Windows app gets a link by itself when it hears of a 401, and may
  // have missed one: remind it now and then, not more often than it acts.
  useEffect(() => {
    const id = setInterval(askAppForLink, ASK_AGAIN_MS)
    return () => clearInterval(id)
  }, [])
  const [title, why] =
    access === 'link_used'
      ? ['This link was already used', 'Each link works once, for 10 minutes. That keeps your computer safe.']
      : access === 'expired'
        ? ['Open this page again', 'This page lost its access. That happens when the host app restarts.']
        : ['Open this page from the host app', 'This page only works when the host app opens it for you.']
  return (
    <Centre title={title}>
      <p>{why}</p>
      <p>Run this on this computer for a new link:</p>
      <code className="cmd">overlobby open</code>
    </Centre>
  )
}

/** The host app runs but did not answer in time. The status keeps polling, so this goes away by itself. */
export function Busy() {
  return (
    <Centre title={BUSY.title}>
      <p role="alert">{BUSY.body}</p>
    </Centre>
  )
}

/** The host app does not answer: it stopped or is restarting. The status keeps polling, so this goes away by itself. */
export function Stopped() {
  return (
    <Centre title="The host app isn’t running">
      <p role="alert">Players can’t join until it runs again. Start it, and this comes back by itself.</p>
    </Centre>
  )
}
