import { useEffect, useRef, useState } from 'react'
import { Icon } from '../ui/index.ts'
import { codeOf } from '../api/client.ts'
import { useCancelClaim, useClaim, useStartClaim, useStatus } from '../api/queries.ts'
import type { Claim } from '../api/types.ts'
import { Button, Copy, Details, Spinner } from '../components/bits.tsx'
import { BoostSwitch } from '../components/BoostSwitch.tsx'
import { ReportBug } from '../components/ReportBug.tsx'
import { Centre, Loading, NoAnswer } from '../components/Gate.tsx'
import { openLink, safeLink } from '../links.ts'
import { claimError, startError } from '../words.ts'

function minutes(s: number | null): string {
  if (s === null) return ''
  const m = Math.max(1, Math.ceil(s / 60))
  return `The code works for ${m} more ${m === 1 ? 'minute' : 'minutes'}.`
}

/** Pairing fills the window until this computer has an account. The report stays open while the steps change. */
export function Setup() {
  return (
    <>
      <Steps />
      <footer className="corner">
        <ReportBug className="btn btn--quiet" />
      </footer>
    </>
  )
}

function Steps() {
  const claim = useClaim()
  const state = claim.data?.state
  const before = useRef<string | undefined>(undefined)
  // Tell keyboard and screen-reader users the step changed (not on first load).
  useEffect(() => {
    if (before.current && state && state !== 'starting' && before.current !== state) document.querySelector<HTMLElement>('main h1')?.focus()
    before.current = state
  }, [state])

  // A press on "Pair this computer" opens the approval page once, when its
  // code arrives. A claim that was already waiting opens nothing.
  const pressed = useRef(false)
  const [opened, setOpened] = useState<string | null>(null)
  const code = claim.data?.code ?? null
  const link = safeLink(claim.data?.approval_url ?? null)
  useEffect(() => {
    if (!pressed.current || state === 'starting') return
    pressed.current = false
    if (state === 'waiting' && code && link && openLink(link)) setOpened(code)
  }, [state, code, link])

  if (claim.isPending) return <Loading />
  if (claim.isError) return <NoAnswer retry={() => void claim.refetch()} />
  if (claim.data.state === 'approved') {
    return (
      <Centre title="This computer is set up">
        <p>{claim.data.account ? `It belongs to ${claim.data.account} now.` : 'It’s paired with your account now.'}</p>
        <Spinner />
      </Centre>
    )
  }
  if (state === 'waiting' && code) {
    return <Approve code={code} link={link} expires={claim.data.expires_in_s} opened={opened === code} onOpen={() => setOpened(code)} />
  }
  return <Start claim={claim.data} onStarted={() => (pressed.current = true)} />
}

function Start({ claim, onStarted }: { claim: Claim; onStarted: () => void }) {
  const start = useStartClaim()
  const boost = useStatus().data?.boost
  const busy = claim.state === 'starting' || start.isPending
  const failed = claim.state === 'failed'
  const problem = start.isError
    ? startError(codeOf(start.error))
    : failed && claim.error
      ? claimError(claim.error.code)
      : null
  return (
    <Centre title={failed ? 'Setup didn’t finish' : 'Set up this computer'}>
      {problem ? (
        <div role="alert" className="centre__problem">
          <p>{problem}</p>
          {failed && claim.error ? <Details>{claim.error.detail}</Details> : null}
        </div>
      ) : (
        <p>Pair it with your account, so friends can join your games.</p>
      )}
      <Button look="primary" onClick={() => start.mutate(undefined, { onSuccess: (c) => c.state === 'starting' && onStarted() })} disabled={busy}>
        {busy ? <Spinner /> : null}
        {busy ? 'Getting a code…' : problem ? 'Try again' : 'Pair this computer'}
      </Button>
      {boost ? (
        <section className="centre__play" aria-labelledby="only-playing">
          <h2 id="only-playing">Only here to play?</h2>
          <p>You don’t need to pair this computer.</p>
          <BoostSwitch boost={boost} />
        </section>
      ) : null}
    </Centre>
  )
}

/** `opened`: the page is known to have opened. A blocked pop-up and the desktop window don't tell, so the button is always the way there. */
function Approve({ code, link, expires, opened, onOpen }: { code: string; link: string | null; expires: number | null; opened: boolean; onOpen: () => void }) {
  const cancel = useCancelClaim()
  return (
    <Centre title="Press Pair in your browser" mark={false}>
      <p>Check that it shows the same code.</p>
      <Copy className="code" value={code} label="Copy code" />
      {link ? (
        <a className={`btn btn--${opened ? 'plain' : 'primary'}`} href={link} target="_blank" rel="noopener noreferrer" onClick={onOpen}>
          {opened ? 'Open the page again' : 'Open the page'}
          <Icon name="external" size={16} />
        </a>
      ) : null}
      <p className="waiting">
        <Spinner />
        <span>
          <span role="status">Waiting for you.</span> {minutes(expires)}
        </span>
      </p>
      <Button look="quiet" onClick={() => cancel.mutate()} disabled={cancel.isPending}>
        Cancel
      </Button>
    </Centre>
  )
}
