import { Icon, SegmentedControl } from '../ui/index.ts'
import { useChooseLocations } from '../api/queries.ts'
import type { Connections, Location, LocationChoice } from '../api/types.ts'
import { chosenState, locationState } from '../words.ts'
import { Flag, locationName, LocationPicker } from './LocationPicker.tsx'
import { Measures } from './Measures.tsx'

const far = (l: Location) => l.ping_ms ?? 1e9
const nextDoor = (a: Location, b: Location) => a.id === b.id || (!!a.site && a.site === b.site)

/** A backup for `main`: the first that isn't next door to it. null leaves it to the host app. */
function backupFor(main: Location, wanted: (Location | undefined)[]): number | null {
  return wanted.find((l) => l && !nextDoor(l, main))?.id ?? null
}

type Picked = ReturnType<typeof useLocationChoice>

/** Who picks the locations, as just asked for, and how to change that. Saves at once. */
export function useLocationChoice(c: Connections | undefined) {
  const save = useChooseLocations()
  return {
    choice: (save.isPending ? save.variables : c?.choice) ?? null,
    locations: (c?.locations ?? []).filter((l) => l.id !== null),
    failed: save.isError,
    choose: (to: LocationChoice) => save.mutate(to),
  }
}

export function ModeSwitch({ choice, locations, failed, choose }: Picked) {
  /** Starts from what is in use, so that the switch itself moves nobody. */
  const byHand = () => {
    const closest = [...locations].sort((a, b) => far(a) - far(b))
    const first = closest.find((l) => l.in_use) ?? closest[0]
    if (first) choose({ automatic: false, primary: first.id, backup: backupFor(first, [...closest.filter((l) => l.state === 'connected'), ...closest.filter((l) => l.ping_ms !== null)]) })
  }
  return (
    <div className="mode">
      {failed ? (
        <span role="alert" className="is-bad">
          This didn’t save. Try again.
        </span>
      ) : null}
      <SegmentedControl
        legend="Who picks the locations"
        hideLegend
        name="location-mode"
        value={choice?.automatic === false ? 'manual' : 'automatic'}
        onChange={(v) => (v === 'manual' ? byHand() : choose({ automatic: true, primary: null, backup: null }))}
        options={[
          { value: 'automatic', label: 'Automatic' },
          { value: 'manual', label: 'Manual' },
        ]}
      />
    </div>
  )
}

/** The host's main and backup location, each with its readings. */
export function ChosenLocations({ choice, locations, choose }: Omit<Picked, 'choice'> & { choice: LocationChoice }) {
  const find = (id: number | null) => locations.find((l) => id !== null && l.id === id)
  const main = find(choice.primary)
  const backup = find(choice.backup)
  const used = locations.find((l) => l.in_use)
  // Left to us: the one that is ready now.
  const ours = backup ? undefined : locations.find((l) => l.state === 'connected' && !l.in_use && l.id !== main?.id)
  const standIn = used && used.id !== main?.id && used.id !== backup?.id ? used : null

  const setMain = (id: number | null) => {
    const to = find(id)
    // The old main location steps in when the backup becomes the main one.
    if (to) choose({ automatic: false, primary: id, backup: choice.backup === null ? null : backupFor(to, [backup, main]) })
  }
  return (
    <>
      {standIn ? (
        <div className="box stand-in">
          <div className="row place">
            <Flag name={standIn.name} />
            <div className="row__text">
              <strong>{locationName(standIn)}</strong>
              <State {...locationState(standIn)} label="In use for now" />
            </div>
            <Measures l={standIn} h={standIn.history} />
          </div>
        </div>
      ) : null}
      <div className="slots">
        <Slot title="Main" l={main} state={chosenState(main)}>
          <LocationPicker label="Main location" value={main ?? null} options={locations} tag={(l) => (l.id === backup?.id ? 'Backup' : null)} onPick={setMain} />
        </Slot>
        <Slot title="Backup" l={backup ?? ours} state={backup ? locationState(backup) : ours ? { status: 'online', label: `${locationName(ours)} is ready` } : { status: 'checking', label: 'Finding the best one…' }}>
          <LocationPicker
            label="Backup location"
            automatic="Best one left"
            value={backup ?? null}
            options={main ? locations.filter((l) => !nextDoor(l, main)) : []}
            onPick={(id) => main && choose({ automatic: false, primary: choice.primary, backup: id })}
          />
        </Slot>
      </div>
      <p className="slots__note">
        <Icon name="info" size={14} />
        If neither can be reached, we use the closest one until they’re back.
      </p>
    </>
  )
}

function State({ status, label }: { status: string; label: string }) {
  return (
    <p>
      <i className={`dot is-${status}`} />
      {label}
    </p>
  )
}

function Slot({ title, l, state, children }: { title: string; l: Location | undefined; state: { status: string; label: string }; children: React.ReactNode }) {
  return (
    <section className="box slot" aria-label={title}>
      <div className="slot__head">
        <h3>{title}</h3>
        <State {...state} />
      </div>
      {children}
      {l ? <Measures l={l} h={l.history} /> : null}
    </section>
  )
}
