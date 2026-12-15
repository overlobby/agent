import { pingQuality } from '../ui/index.ts'
import type { Boost as BoostState, BoostWay } from '../api/types.ts'
import { Details } from '../components/bits.tsx'
import { BoostLocation } from '../components/BoostLocation.tsx'
import { BoostMap } from '../components/BoostMap.tsx'
import { BoostSwitch } from '../components/BoostSwitch.tsx'
import { Flag } from '../components/LocationPicker.tsx'
import { Measure } from '../components/Measures.tsx'
import { Screen } from '../components/Shell.tsx'
import { placeName } from '../places.ts'
import { boostHeadline, mbps, ping } from '../words.ts'

/** For when this computer plays: the switch, the way the open game takes, and its numbers. */
export function Boost({ boost }: { boost: BoostState }) {
  const h = boostHeadline(boost)
  // Where the open game goes in; null while none is open.
  const location = boost.on && boost.state === 'on' ? boost.location : null
  return (
    <Screen title="Boost" aside={<BoostSwitch boost={boost} compact />}>
      {boost.on && boost.state === 'on' && boost.places.length > 0 ? <BoostLocation boost={boost} /> : null}
      <div className="boost">
        <div className="boost__map">
          <BoostMap boost={boost} />
          <div className="boost__head" role="status">
            <h2>{h.title}</h2>
            {h.body ? <p>{h.body}</p> : null}
          </div>
        </div>
        {location !== null && boost.way ? <Numbers location={location} way={boost.way} /> : null}
      </div>
      {boost.state === 'failed' && boost.error ? <Details>{boost.error}</Details> : null}
      <p id="boost-note" className="group__note">
        Only games hosted with us use boost. Your other traffic isn’t touched.
      </p>
    </Screen>
  )
}

/** A location's row as on Connection, with the same graphs. */
function Numbers({ location, way }: { location: string; way: BoostWay }) {
  const { step_s, ping_ms, down_bps, up_bps } = way.history
  // The whole way, when all of it is known.
  const rest = way.between_ms === null || way.host_ms === null ? null : way.between_ms + way.host_ms
  const pings = ping_ms.map((ms) => (ms === null ? null : ms + (rest ?? 0)))
  const now = pings.at(-1) ?? null
  // Ten minutes of readings; the usual number when the step is not a sane one.
  const points = step_s > 0 ? Math.ceil(600 / step_s) : undefined
  const traffic = { say: mbps, points, minSpan: 200_000, fromZero: true }
  const latest = (v: number[]) => (v.length > 0 ? mbps(v.at(-1)!) : 'Unknown')
  return (
    <div className="row place">
      <Flag name={location} />
      <div className="row__text">
        <strong>{placeName(location)}</strong>
        <p>
          <i className="dot is-online" />
          In use
        </p>
      </div>
      <dl className="measures">
        <Measure name="Download" value={latest(down_bps)} values={down_bps} {...traffic} />
        <Measure name="Upload" value={latest(up_bps)} values={up_bps} {...traffic} />
        <Measure name={rest === null ? 'Ping to here' : 'Ping'} value={now === null ? 'Unknown' : ping(now)} tone={pingQuality(now)} values={pings} say={ping} points={points} minSpan={40} />
      </dl>
    </div>
  )
}
