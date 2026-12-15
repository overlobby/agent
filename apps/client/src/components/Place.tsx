import type { Location } from '../api/types.ts'
import { placeName } from '../places.ts'
import { locationState, ping } from '../words.ts'
import { Spinner } from './bits.tsx'
import { Flag } from './LocationPicker.tsx'
import { Measures } from './Measures.tsx'

/** One location: its state and its numbers. */
export function Place({ l, soon }: { l: Location; soon: boolean }) {
  const st = locationState(l)
  const h = l.history
  return (
    <li className={`row place ${l.in_use ? 'is-used' : l.state === 'connected' ? 'is-backup' : 'is-spare'}`}>
      <Flag name={l.name} />
      <strong className="place__name">{placeName(l.name) || 'Unnamed location'}</strong>
      <p className="place__state">
        <i className={l.state === 'not_needed' ? 'dot' : `dot is-${st.status}`} />
        <span>{soon ? 'Switching soon' : st.label}</span>
      </p>
      {h || l.state === 'connected' ? <Measures l={l} h={h} /> : <span className="place__ping">{l.ping_ms !== null ? ping(l.ping_ms) : <Spinner />}</span>}
    </li>
  )
}
