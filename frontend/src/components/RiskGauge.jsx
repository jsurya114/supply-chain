// RiskGauge.jsx: half-circle gauge showing the project's score from 0 to 100.
// The colour follows the label: Low green, Medium amber, High orange, Critical red.
import { PolarAngleAxis, RadialBar, RadialBarChart } from 'recharts'

// Colours come from theme.css (the old gauge is replaced by the new SVG Gauge in Step D).
const LABEL_COLORS = {
  Low: 'var(--color-low)',
  Medium: 'var(--color-medium)',
  High: 'var(--color-high)',
  Critical: 'var(--color-critical)',
}

export default function RiskGauge({ score, label }) {
  const data = [{ name: 'Risk score', value: score, fill: LABEL_COLORS[label] }]

  return (
    <div className="gauge" role="img" aria-label={`Project risk score ${score} out of 100, rated ${label}`}>
      <RadialBarChart width={300} height={165} cx={150} cy={150} innerRadius={100} outerRadius={140}
        barSize={26} startAngle={180} endAngle={0} data={data}>
        <PolarAngleAxis type="number" domain={[0, 100]} tick={false} axisLine={false} />
        <RadialBar dataKey="value" background={{ fill: 'var(--color-border)' }} cornerRadius={13} />
      </RadialBarChart>
      <div className="gauge-reading">
        <span className="gauge-score">{score}</span>
        <span className="gauge-label" style={{ color: LABEL_COLORS[label] }}>{label} risk</span>
      </div>
      <p className="gauge-legend">Low 0–29 · Medium 30–59 · High 60–79 · Critical 80–100</p>
    </div>
  )
}
