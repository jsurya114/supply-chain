// Gauge.jsx: the semicircle risk gauge, drawn as plain SVG (no chart library).
//
// How it works: we draw one half-circle path twice. The grey one is the empty track.
// The coloured one is the same path, but `strokeDasharray="<score> 100"` with pathLength=100
// draws only the first <score>% of it. Little gaps mark where the bands change (30, 60, 80).
// The colour comes from the risk band: --color-low / medium / high / critical.
import { useEffect, useState } from 'react'
import { RISK_BANDS, bandForScore } from '../../utils/riskBands'

const CENTER_X = 120
const CENTER_Y = 120
const RADIUS = 100
const TRACK_WIDTH = 16
const BAND_STARTS = [30, 60, 80] // where Medium, High and Critical begin

// A half circle from the left end, over the top, to the right end.
const ARC_PATH = `M ${CENTER_X - RADIUS} ${CENTER_Y} A ${RADIUS} ${RADIUS} 0 0 1 ${CENTER_X + RADIUS} ${CENTER_Y}`

// A short line across the track at a given score (0 = far left, 100 = far right).
function tickAt(score) {
  const angle = Math.PI * (1 - score / 100)
  const inner = RADIUS - TRACK_WIDTH / 2 - 1
  const outer = RADIUS + TRACK_WIDTH / 2 + 1
  return {
    x1: CENTER_X + inner * Math.cos(angle),
    y1: CENTER_Y - inner * Math.sin(angle),
    x2: CENTER_X + outer * Math.cos(angle),
    y2: CENTER_Y - outer * Math.sin(angle),
  }
}

export default function Gauge({ score, label }) {
  // Use the backend's label; fall back to the score if the label is ever missing.
  const band = RISK_BANDS.find((candidate) => candidate.label === label) ?? bandForScore(score)

  // Start empty and fill up once on first show: a small animation that says "this is a measurement".
  const [shownScore, setShownScore] = useState(0)
  useEffect(() => {
    const frame = requestAnimationFrame(() => setShownScore(score))
    return () => cancelAnimationFrame(frame)
  }, [score])

  return (
    <figure className="ui-gauge" aria-label={`Risk score ${score} out of 100, rated ${band.label}`}>
      <svg viewBox="0 0 240 140" role="img" aria-hidden="true">
        <path d={ARC_PATH} className="ui-gauge-track" pathLength="100" strokeWidth={TRACK_WIDTH} />
        {shownScore > 0 && (
          <path
            d={ARC_PATH}
            className="ui-gauge-value"
            pathLength="100"
            strokeWidth={TRACK_WIDTH}
            strokeDasharray={`${shownScore} 100`}
            style={{ stroke: `var(--color-${band.level})` }}
          />
        )}
        {BAND_STARTS.map((start) => (
          <line key={start} {...tickAt(start)} className="ui-gauge-tick" />
        ))}
        <text x={CENTER_X} y="106" className="ui-gauge-score">
          {score}
        </text>
        <text x={CENTER_X} y="130" className="ui-gauge-label" style={{ fill: `var(--color-${band.level})` }}>
          {band.label} risk
        </text>
      </svg>

      {/* The legend repeats the bands in words, so colour is never the only clue. */}
      <ul className="ui-gauge-legend">
        {RISK_BANDS.map((item) => (
          <li key={item.level}>
            <span className="ui-gauge-dot" style={{ background: `var(--color-${item.level})` }} aria-hidden="true" />
            {item.label} {item.min}–{item.max}
          </li>
        ))}
      </ul>
    </figure>
  )
}
