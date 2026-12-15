import { useSetBoost } from '../api/queries.ts'
import type { Boost } from '../api/types.ts'
import { boostChoiceNote } from '../words.ts'
import { LocationPicker } from './LocationPicker.tsx'

/** Where games go in: left to us, or always the same location. Saves at once. */
export function BoostLocation({ boost }: { boost: Boost }) {
  const set = useSetBoost()
  const chosen = set.isPending && 'location' in set.variables ? set.variables.location : boost.chosen
  // One we no longer have is not used either.
  const value = boost.places.find((p) => p.id === chosen) ?? null
  const note = value ? boostChoiceNote(value, boost.location) : null
  return (
    <div className="boost__location">
      <span aria-hidden="true">Location</span>
      <LocationPicker
        label="Location"
        automatic="Best one"
        value={value}
        options={boost.places.map((p) => ({ ...p, state: p.ping_ms === null ? 'no_answer' : undefined }))}
        onPick={(location) => set.mutate({ location })}
      />
      {set.isError ? (
        <p role="alert" className="is-bad">
          This didn’t save. Try again.
        </p>
      ) : note ? (
        <p>{note}</p>
      ) : null}
    </div>
  )
}
