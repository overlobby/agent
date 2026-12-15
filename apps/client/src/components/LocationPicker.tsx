import { useEffect, useId, useRef, useState, type KeyboardEvent } from 'react'
import { Icon, pingQuality } from '../ui/index.ts'
import type { Location } from '../api/types.ts'
import { placeFlag, placeName } from '../places.ts'
import { ping } from '../words.ts'

export function Flag({ name }: { name: string }) {
  const flag = placeFlag(name)
  return flag ? <img className="place__flag" src={flag} alt="" width={24} height={24} draggable={false} /> : <Icon name="globe" size={24} className="place__flag is-info" />
}

export type Choosable = Pick<Location, 'id' | 'name' | 'ping_ms'> & { state?: Location['state'] }

export const locationName = (l: Choosable) => placeName(l.name) || 'Unnamed location'

/**
 * A button with the chosen location, and the list of them, closest first. The
 * list keeps its order while it is open, though the pings in it are live.
 *
 * @param automatic Offers to leave it to us, as the first choice (null): what that means, in a few words.
 * @param tag A word on a location that has the other role.
 */
export function LocationPicker({ label, value, options, automatic, tag = () => null, onPick }: { label: string; value: Choosable | null; options: Choosable[]; automatic?: string; tag?: (l: Choosable) => string | null; onPick: (id: number | null) => void }) {
  const uid = useId()
  const button = useRef<HTMLButtonElement>(null)
  const list = useRef<HTMLDivElement>(null)
  const [order, setOrder] = useState<(number | null)[] | null>(null)
  const [at, setAt] = useState(0)
  const open = order !== null

  useEffect(() => {
    if (!open) return
    list.current?.focus()
    list.current?.scrollIntoView?.({ block: 'nearest' })
  }, [open])
  useEffect(() => {
    if (open) list.current?.children[at]?.scrollIntoView?.({ block: 'nearest' })
  }, [open, at])

  const show = () => {
    const ids = [...options].sort((a, b) => (a.ping_ms ?? 1e9) - (b.ping_ms ?? 1e9)).map((l) => l.id)
    const all = automatic ? [null, ...ids] : ids
    setAt(Math.max(0, all.indexOf(value?.id ?? null)))
    setOrder(all)
  }
  const close = () => {
    setOrder(null)
    button.current?.focus()
  }
  const pick = (id: number | null) => {
    close()
    if (id !== (value?.id ?? null)) onPick(id)
  }
  const onKey = (e: KeyboardEvent) => {
    const last = (order?.length ?? 1) - 1
    const to = { ArrowDown: Math.min(at + 1, last), ArrowUp: Math.max(at - 1, 0), Home: 0, End: last }[e.key]
    if (to !== undefined) setAt(to)
    else if (e.key === 'Enter' || e.key === ' ') pick(order?.[at] ?? null)
    else if (e.key === 'Escape') close()
    else return
    e.preventDefault()
  }

  return (
    <div className="picker">
      <button ref={button} type="button" className="picker__button" aria-haspopup="listbox" aria-expanded={open} aria-labelledby={`${uid}-label ${uid}-value`} onPointerDown={(e) => open && e.preventDefault()} onClick={() => (open ? close() : show())}>
        <span id={`${uid}-label`} className="sr">
          {label}
        </span>
        {value ? <Flag name={value.name} /> : <Icon name={automatic ? 'refresh' : 'globe'} size={24} className="place__flag is-info" />}
        <strong id={`${uid}-value`}>{value ? locationName(value) : automatic ? 'Automatic' : 'Pick a location'}</strong>
        <Icon name="chevron-down" size={18} className="picker__arrow" />
      </button>
      {order ? (
        <div ref={list} className="picker__list" role="listbox" tabIndex={-1} aria-label={label} aria-activedescendant={`${uid}-${at}`} onKeyDown={onKey} onBlur={() => setOrder(null)}>
          {order.map((id, i) => {
            const l = options.find((o) => o.id === id)
            if (id !== null && !l) return null
            const chosen = id === (value?.id ?? null)
            const role = l ? tag(l) : null
            return (
              // Pressing must not take the focus from the list, or it would close first.
              <div key={id ?? 'auto'} id={`${uid}-${i}`} role="option" aria-selected={chosen} className={i === at ? 'picker__option is-at' : 'picker__option'} onPointerMove={() => i !== at && setAt(i)} onMouseDown={(e) => e.preventDefault()} onClick={() => pick(id)}>
                {l ? <Flag name={l.name} /> : <Icon name="refresh" size={24} className="place__flag is-info" />}
                <span className="picker__name">
                  {l ? locationName(l) : 'Automatic'}
                  {role ? <small>{role}</small> : null}
                </span>
                <span className={`picker__ping is-${l ? pingQuality(l.ping_ms) : 'unknown'}`}>{l ? (l.ping_ms !== null ? ping(l.ping_ms) : l.state === 'no_answer' ? 'No answer' : 'Unknown') : automatic}</span>
                <Icon name="check" size={16} className="picker__check" />
              </div>
            )
          })}
        </div>
      ) : null}
    </div>
  )
}
