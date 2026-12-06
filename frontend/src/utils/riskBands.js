// riskBands.js: the four risk bands, the same ones the backend uses
// (0-29 Low, 30-59 Medium, 60-79 High, 80-100 Critical).
// The `level` is also the name of the colour variable in theme.css (--color-low, --color-high ...).

export const RISK_BANDS = [
  { label: 'Low', level: 'low', min: 0, max: 29 },
  { label: 'Medium', level: 'medium', min: 30, max: 59 },
  { label: 'High', level: 'high', min: 60, max: 79 },
  { label: 'Critical', level: 'critical', min: 80, max: 100 },
]

// 68 -> { label: 'High', level: 'high', ... }
export function bandForScore(score) {
  return RISK_BANDS.find((band) => score >= band.min && score <= band.max) ?? RISK_BANDS[0]
}

// 'High' -> 'high'. Anything we do not recognise (e.g. 'Unknown') becomes 'unknown'.
export function levelForLabel(label) {
  const band = RISK_BANDS.find((candidate) => candidate.label === label)
  return band ? band.level : 'unknown'
}
