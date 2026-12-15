import { useEffect, useLayoutEffect, useRef, useState, type FormEvent, type ReactNode } from 'react'
import { useLocation } from 'react-router'
import { Icon } from '../ui/index.ts'
import { LocalApiError } from '../api/client.ts'
import { useReportBug, useStatus } from '../api/queries.ts'
import { reportContents, reportError } from '../words.ts'
import { Button, Spinner } from './bits.tsx'

/** The agent and the API refuse longer ones. */
const MAX_MESSAGE = 2000

/**
 * "Report a bug" and its dialog. The agent adds its log and state
 * (crates/agent/src/local/bugreport.rs): the dialog says what that is, so
 * change both together. What was typed stays when the dialog is closed.
 */
export function ReportBug({ className }: { className: string }) {
  const [open, setOpen] = useState(false)
  const [message, setMessage] = useState('')
  const report = useReportBug()
  const { pathname, state } = useLocation()
  // Settings has the button, but the bug is more likely on the screen before it.
  const from: unknown = typeof state === 'object' && state !== null && 'from' in state ? state.from : undefined
  const page = typeof from === 'string' ? from : pathname

  function close() {
    setOpen(false)
    if (report.isSuccess) setMessage('')
    report.reset()
  }
  /** The browser closed it (a second Escape while sending): what is sent still arrives, and shows when it opens again. */
  function closed() {
    if (report.isPending) setOpen(false)
    else close()
  }
  return (
    <>
      <button type="button" className={className} title="Report a bug" onClick={() => setOpen(true)}>
        <Icon name="flag" size={18} />
        <span>Report a bug</span>
      </button>
      {open ? (
        <Dialog busy={report.isPending} onClose={close} onClosed={closed}>
          {report.isSuccess ? (
            <Sent id={report.data.id} close={close} />
          ) : (
            <Form message={message} setMessage={setMessage} report={report} send={() => report.mutate({ message: message.trim(), page })} close={close} />
          )}
        </Dialog>
      ) : null}
    </>
  )
}

/** The native modal dialog keeps Tab inside, closes on Escape and gives focus back. */
function Dialog({ busy, onClose, onClosed, children }: { busy: boolean; onClose: () => void; onClosed: () => void; children: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null)
  // Before the effects of what is in it, which set the focus.
  useLayoutEffect(() => {
    const d = ref.current!
    // jsdom has no showModal.
    if (typeof d.showModal === 'function') d.showModal()
    else d.setAttribute('open', '')
    return () => {
      if (typeof d.close === 'function') d.close()
    }
  }, [])
  return (
    <dialog
      ref={ref}
      className="dialog"
      aria-labelledby="report-title"
      onCancel={(e) => {
        e.preventDefault()
        if (!busy) onClose()
      }}
      // Closed without asking (Chromium does on a second Escape): follow it.
      onClose={onClosed}
    >
      {children}
    </dialog>
  )
}

function Form({ message, setMessage, report, send, close }: { message: string; setMessage: (m: string) => void; report: ReturnType<typeof useReportBug>; send: () => void; close: () => void }) {
  const field = useRef<HTMLTextAreaElement>(null)
  const [empty, setEmpty] = useState(false)
  const boost = Boolean(useStatus().data?.boost)
  const busy = report.isPending
  useEffect(() => field.current?.focus(), [])

  function submit(e: FormEvent) {
    e.preventDefault()
    if (busy) return
    if (!message.trim()) {
      setEmpty(true)
      field.current?.focus()
      return
    }
    send()
  }
  const problem = empty ? 'Say what went wrong first.' : report.isError ? reportError(report.error instanceof LocalApiError ? report.error.code : 'unexpected') : null
  return (
    <form onSubmit={submit} noValidate>
      <h2 id="report-title">Report a bug</h2>
      <label htmlFor="report-message">What went wrong?</label>
      <p id="report-hint">Say what you did, and what happened.</p>
      <textarea
        ref={field}
        id="report-message"
        className="input input--long"
        rows={5}
        maxLength={MAX_MESSAGE}
        value={message}
        readOnly={busy}
        aria-invalid={empty || undefined}
        aria-describedby={problem ? 'report-hint report-problem' : 'report-hint'}
        onChange={(e) => {
          setMessage(e.target.value)
          setEmpty(false)
        }}
      />
      {problem ? (
        <p id="report-problem" role="alert" className="is-bad">
          {problem}
        </p>
      ) : null}
      <div className="dialog__sent">
        <strong>We also get, to find the bug:</strong>
        <ul>
          {reportContents(boost).map((what) => (
            <li key={what}>{what}</li>
          ))}
        </ul>
        <p>We delete reports after 90 days.</p>
      </div>
      <div className="dialog__foot">
        <Button onClick={close} disabled={busy}>
          Cancel
        </Button>
        <button type="submit" className="btn btn--accent" aria-disabled={busy || undefined}>
          {busy ? <Spinner /> : null}
          {busy ? 'Sending…' : 'Send report'}
        </button>
      </div>
    </form>
  )
}

function Sent({ id, close }: { id: number; close: () => void }) {
  const title = useRef<HTMLHeadingElement>(null)
  useEffect(() => title.current?.focus(), [])
  return (
    <>
      <h2 id="report-title" ref={title} tabIndex={-1}>
        Report sent
      </h2>
      <p>
        It’s report <strong>{id}</strong>. Tell us that number if you talk to us about it.
      </p>
      <div className="dialog__foot">
        <Button look="plain" onClick={close}>
          Close
        </Button>
      </div>
    </>
  )
}
