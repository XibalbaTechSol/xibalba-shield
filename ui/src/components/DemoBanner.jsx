import { DEMO_MODE } from '../demoMode'

/** Visible label required wherever demo/simulated data is rendered. */
export function DemoBanner({ what = 'data' }) {
  if (!DEMO_MODE) return null
  return (
    <div className="api-alert" role="note" data-source="demo">
      <span>
        <b>DEMO MODE</b>: the {what} below is simulated fixture data
        (source: demo), not observed telemetry.
      </span>
    </div>
  )
}
