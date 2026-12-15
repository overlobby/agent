import { useEffect, useRef } from 'react'
import { Icon } from '../ui/index.ts'
import { LocalApiError } from '../api/client.ts'
import { useCancelClaim, useClaim, useStartClaim, useStatus } from '../api/queries.ts'
import type { Claim } from '../api/types.ts'
import { Button, Copy, Details, Spinner } from '../components/bits.tsx'
import { BoostSwitch } from '../components/BoostSwitch.tsx'
import { ReportBug } from '../components/ReportBug.tsx'
import { Centre, Loading, NoAnswer } from '../components/Gate.tsx'
import { safeLink } from '../links.ts'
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
  if (claim.data.state === 'waiting' && claim.data.code) return <Approve claim={claim.data} code={claim.data.code} />
  return <Start claim={claim.data} />
}

function Start({ claim }: { claim: Claim }) {
  const start = useStartClaim()
  const boost = useStatus().data?.boost
  const busy = claim.state === 'starting' || start.isPending
  const failed = claim.state === 'failed'
  const problem = start.isError
    ? startError(start.error instanceof LocalApiError ? start.error.code : 'unexpected')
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
        <p>Pair it with your account, so players can join your games.</p>
      )}
      <Button look="primary" onClick={() => start.mutate()} disabled={busy}>
        {busy ? <Spinner /> : null}
        {busy ? 'Getting a code…' : problem ? 'Try again' : 'Get a pairing code'}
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

function Approve({ claim, code }: { claim: Claim; code: string }) {
  const cancel = useCancelClaim()
  const link = safeLink(claim.approval_url)
  return (
    <Centre title="Approve this code" mark={false}>
      <p>Open the approval page, check that the code is the same, then add this computer.</p>
      <Copy className="code" value={code} label="Copy code" />
      {link ? (
        <a className="btn btn--primary" href={link} target="_blank" rel="noopener noreferrer">
          Open the approval page
          <Icon name="external" size={16} />
        </a>
      ) : null}
      <p className="waiting" role="status">
        <Spinner />
        Waiting for you to approve…
      </p>
      <div className="centre__foot">
        <p>{minutes(claim.expires_in_s)}</p>
        <p>
          Fingerprint <code>{claim.fingerprint}</code>
        </p>
        <Button look="quiet" onClick={() => cancel.mutate()} disabled={cancel.isPending}>
          Cancel setup
        </Button>
      </div>
    </Centre>
  )
}
