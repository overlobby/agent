import { Fragment, useCallback, useEffect, useRef, useState, type CSSProperties } from 'react'
import { cx } from './cx.ts'

/**
 * A hostname that may wrap only after a dot: breaking at the hyphen in
 * "great-capybara" would read as two addresses. A trailing port
 * (":27015") is kept whole and is the preferred break: the host is an
 * inline-block, so the line breaks before the port first, and the host
 * only breaks at its own dots when it can't fit on a line by itself.
 */
export function Address({ value, className, id }: { value: string; className?: string; id?: string }) {
  const m = /^(.*?)(:\d{1,5})$/.exec(value)
  const host = m ? m[1]! : value
  const port = m ? m[2]! : null
  const parts = host.split('.')
  const hostNodes = parts.map((part, i) => (
    <Fragment key={i}>
      <span className={i === 0 ? 'ui-address__head' : 'ui-address__rest'}>
        {part}
        {i < parts.length - 1 && '.'}
      </span>
      {i < parts.length - 1 && <wbr />}
    </Fragment>
  ))
  return (
    // The length lets a card pick the size that fits on one line.
    <code id={id} style={{ '--address-chars': value.length } as CSSProperties} className={cx('ui-address', port !== null && 'ui-address--port', value.length > 24 && 'ui-address--long', value.length > 34 && 'ui-address--xlong', className)}>
      {port === null ? (
        hostNodes
      ) : (
        <>
          <span className="ui-address__host">{hostNodes}</span>
          <wbr />
          <span className="ui-address__port">{port}</span>
        </>
      )}
    </code>
  )
}

export type CopyState = 'idle' | 'copied' | 'failed'

/**
 * Browsers offer `navigator.clipboard` only on https and localhost. On plain
 * http (the test lab) the older command still works, from a selected field.
 */
async function writeClipboard(text: string) {
  if (navigator.clipboard) return navigator.clipboard.writeText(text)
  const focused = document.activeElement
  const field = document.createElement('textarea')
  field.value = text
  field.readOnly = true
  field.setAttribute('aria-hidden', 'true')
  field.style.cssText = 'position:fixed;top:0;opacity:0'
  // Inside an open dialog: focus can't leave it.
  ;(focused?.closest('dialog') ?? document.body).append(field)
  try {
    field.focus({ preventScroll: true })
    field.select()
    if (!document.execCommand('copy')) throw new Error('copy refused')
  } finally {
    field.remove()
    if (focused instanceof HTMLElement) focused.focus({ preventScroll: true })
  }
}

/** Copies text; the state returns to idle after `resetMs`. Each successful copy bumps `count` (to replay animations). */
export function useCopy(resetMs = 2400) {
  const [state, setState] = useState<CopyState>('idle')
  const [count, setCount] = useState(0)
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined)
  useEffect(() => () => clearTimeout(timer.current), [])
  const copy = useCallback(
    async (text: string) => {
      clearTimeout(timer.current)
      try {
        await writeClipboard(text)
        setState('copied')
        setCount((c) => c + 1)
      } catch {
        setState('failed')
      }
      timer.current = setTimeout(() => setState('idle'), resetMs)
    },
    [resetMs],
  )
  return { state, count, copy }
}
