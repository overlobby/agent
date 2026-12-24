import { useId } from 'react'

/**
 * Pick one view or setting from two to four short options (Java / Bedrock,
 * Dark / Light). Native radios: arrow keys move, Tab leaves. `legend` names
 * the group for screen readers.
 */
export function SegmentedControl<V extends string>({ legend, name, value, onChange, options }: { legend: string; name: string; value: V; onChange: (value: V) => void; options: { value: V; label: string }[] }) {
  const id = useId()
  return (
    <fieldset className="ui-segmented">
      <legend className="ui-visually-hidden">{legend}</legend>
      <div className="ui-segmented__track">
        {options.map((o) => (
          <span key={o.value} className="ui-segmented__item">
            <input id={`${id}-${o.value}`} type="radio" name={name} value={o.value} checked={value === o.value} onChange={() => onChange(o.value)} />
            <label htmlFor={`${id}-${o.value}`}>{o.label}</label>
          </span>
        ))}
      </div>
    </fieldset>
  )
}
