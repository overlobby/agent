import { useId } from 'react'
import { cx } from './cx.ts'
import { Icon, type IconName } from './Icon.tsx'

export interface SegmentOption<V extends string> {
  value: V
  label: string
  icon?: IconName
}

export interface SegmentedControlProps<V extends string> {
  /** Names the group for screen readers (and shown when not `hideLegend`). */
  legend: string
  hideLegend?: boolean
  name: string
  value: V
  onChange: (value: V) => void
  options: SegmentOption<V>[]
  size?: 'sm' | 'md'
  className?: string
}

/**
 * Pick one view or setting from two to four short options (Java / Bedrock,
 * Dark / Light). Native radios: arrow keys move, Tab leaves.
 */
export function SegmentedControl<V extends string>({ legend, hideLegend, name, value, onChange, options, size = 'md', className }: SegmentedControlProps<V>) {
  const id = useId()
  return (
    <fieldset className={cx('ui-segmented', `ui-segmented--${size}`, className)}>
      <legend className={hideLegend ? 'ui-visually-hidden' : 'ui-field__label'}>{legend}</legend>
      <div className="ui-segmented__track">
        {options.map((o) => (
          <span key={o.value} className="ui-segmented__item">
            <input id={`${id}-${o.value}`} type="radio" name={name} value={o.value} checked={value === o.value} onChange={() => onChange(o.value)} />
            <label htmlFor={`${id}-${o.value}`}>
              {o.icon && <Icon name={o.icon} size={16} />}
              {o.label}
            </label>
          </span>
        ))}
      </div>
    </fieldset>
  )
}
