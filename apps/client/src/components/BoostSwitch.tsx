import { useSetBoost } from '../api/queries.ts'
import type { Boost } from '../api/types.ts'
import { boostNote } from '../words.ts'
import { Details } from './bits.tsx'

/** Boost routing on or off. For players too, so it also shows before pairing. `compact`: the screen around it says the rest. */
export function BoostSwitch({ boost, compact = false }: { boost: Boost; compact?: boolean }) {
  const set = useSetBoost()
  const on = set.isPending && 'on' in set.variables ? set.variables.on : boost.on
  const box = <input id="boost" type="checkbox" role="switch" className="switch" aria-describedby="boost-note" checked={on} disabled={set.isPending} onChange={(e) => set.mutate({ on: e.target.checked })} />
  const failed = set.isError ? (
    <p role="alert" className="is-bad">
      This didn’t save. Try again.
    </p>
  ) : null
  if (compact) {
    return (
      <div className="boost__switch">
        <label htmlFor="boost">Boost routing</label>
        {box}
        {failed}
      </div>
    )
  }
  return (
    <div className="row row--set">
      <div className="row__text">
        <label htmlFor="boost">Boost routing</label>
        <p id="boost-note">{boostNote(boost)}</p>
        {failed}
        {boost.state === 'failed' && boost.error ? <Details>{boost.error}</Details> : null}
      </div>
      {box}
    </div>
  )
}
