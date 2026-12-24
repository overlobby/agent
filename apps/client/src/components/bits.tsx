import { useEffect, useState, type ComponentProps, type ReactNode } from 'react'
import { Address, Icon, useCopy, type IconName } from '../ui/index.ts'

export function Button({ look = 'plain', className = '', ...rest }: ComponentProps<'button'> & { look?: 'primary' | 'plain' | 'quiet' }) {
  return <button type="button" className={`btn btn--${look} ${className}`} {...rest} />
}

export function Spinner() {
  return <span className="spinner" aria-hidden="true" />
}

/** A value with its copy button. The value stays selectable, so it can be copied by hand too. */
/** `address`: a game's address, which wraps after the game's name or before its port. */
export function Copy({ value, label, address = false, className = '' }: { value: string; label: string; address?: boolean; className?: string }) {
  const { state, copy } = useCopy()
  return (
    <span className={`copy is-${state} ${className}`}>
      {address ? <Address value={value} /> : <code>{value}</code>}
      <button type="button" aria-label={state === 'copied' ? 'Copied' : label} title={state === 'copied' ? 'Copied' : label} onClick={() => void copy(value)}>
        <Icon name={state === 'copied' ? 'check' : 'copy'} size={16} />
      </button>
      <span className="sr" role="status">
        {state === 'copied' ? 'Copied to your clipboard.' : state === 'failed' ? 'That didn’t copy. Select the text and copy it yourself.' : ''}
      </span>
    </span>
  )
}

/** `as`: what holds words here. */
export function SaveFailed({ as: Tag = 'span' }: { as?: 'span' | 'p' }) {
  return (
    <Tag role="alert" className="is-bad">
      This didn’t save. Try again.
    </Tag>
  )
}

export function Notice({ tone, icon, title, children, action }: { tone: 'warn' | 'bad' | 'plain'; icon?: IconName; title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className={`notice is-${tone}`}>
      {icon ? <Icon name={icon} size={18} /> : <Spinner />}
      <div>
        <strong>{title}</strong>
        {children ? <p>{children}</p> : null}
      </div>
      {action}
    </div>
  )
}

/**
 * One fact or setting in a Group, on one line: its name, then its value or
 * input, which line up from row to row, then a word or a button at the end.
 * Give `id` when the value is an input, so that the name labels it.
 */
export function Item({ label, id, hint, action, children }: { label: string; id?: string; hint?: string; action?: ReactNode; children: ReactNode }) {
  return (
    <div className="item">
      {id ? (
        <label className="item__name" htmlFor={id}>
          {label}
        </label>
      ) : (
        <span className="item__name">{label}</span>
      )}
      <div className="item__value">{children}</div>
      {hint ? <span className="item__hint">{hint}</span> : null}
      {action}
    </div>
  )
}

/** Something didn't load: the next poll tries again by itself. */
export function DidNotLoad() {
  return (
    <div role="alert">
      <Notice tone="bad" icon="alert" title="This didn’t load.">
        We keep trying. If it stays like this, restart the host app.
      </Notice>
    </div>
  )
}

export function Details({ children }: { children: ReactNode }) {
  return (
    <details className="more">
      <summary>Details</summary>
      <pre>{children}</pre>
    </details>
  )
}

/** Re-renders now and then so "… ago" stays true. */
export function useNow(every = 15_000) {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), every)
    return () => clearInterval(id)
  }, [every])
  return now
}
