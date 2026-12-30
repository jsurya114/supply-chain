// TrendChart.jsx: the risk score of one project over its scans (Recharts). Loaded only when the History page needs it.
// Points are drawn by SHAPE as well as colour:
//   filled circle   all checks ran
//   hollow circle   an older scan: the score is from vulnerabilities only
//   diamond         some packages were not fully checked, so the score may be too low
// The table under the chart (PointsTable) holds the same numbers for keyboard and screen-reader users.
import { CartesianGrid, Line, LineChart, ReferenceLine, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { KIND_WORDS } from '../../utils/trend'
import { PointShape } from './PointShape'
import { formatDate, shortDate } from '../../utils/format'

const BAND_LINES = [{ y: 30, text: 'Medium 30' }, { y: 60, text: 'High 60' }, { y: 80, text: 'Critical 80' }]

function Dot(props) {
  const { cx, cy, payload } = props
  if (typeof cx !== 'number' || typeof cy !== 'number') return null
  return <PointShape kind={payload.kind} cx={cx} cy={cy} />
}

function PointTooltip({ active, payload }) {
  if (!active || !payload?.length) return null
  const point = payload[0].payload
  return (
    <div className="trend-tooltip">
      <p><strong>{formatDate(point.date)}</strong></p>
      <p>Score {point.score} · {point.label}</p>
      <p>{point.vulnerable} vulnerable {point.vulnerable === 1 ? 'package' : 'packages'}</p>
      <p>{KIND_WORDS[point.kind]}</p>
    </div>
  )
}

export default function TrendChart({ points, summary }) {
  const reduceMotion = typeof window !== 'undefined' && window.matchMedia?.('(prefers-reduced-motion: reduce)').matches

  return (
    <div className="trend-chart" role="img" aria-label={summary}>
      <ResponsiveContainer width="100%" height={260}>
        <LineChart data={points} margin={{ top: 12, right: 16, bottom: 4, left: 0 }} accessibilityLayer>
          <CartesianGrid stroke="var(--color-border)" vertical={false} />
          <XAxis
            dataKey="index" interval="preserveStartEnd" minTickGap={28} stroke="var(--color-muted)" tick={{ fill: 'var(--color-muted)', fontSize: 12 }}
            tickFormatter={(index) => (points[index] ? shortDate(points[index].date) : '')}
          />
          <YAxis domain={[0, 100]} ticks={[0, 30, 60, 80, 100]} width={36} stroke="var(--color-muted)" tick={{ fill: 'var(--color-muted)', fontSize: 12 }} />
          {BAND_LINES.map((band) => (
            <ReferenceLine key={band.y} y={band.y} stroke="var(--color-muted)" strokeDasharray="4 4" label={{ value: band.text, position: 'insideTopRight', fill: 'var(--color-muted)', fontSize: 11 }} />
          ))}
          <Tooltip content={<PointTooltip />} cursor={{ stroke: 'var(--color-muted)' }} />
          <Line
            type="monotone" dataKey="score" stroke="var(--color-accent)" strokeWidth={2.5} dot={<Dot />} activeDot={<Dot />}
            isAnimationActive={!reduceMotion}
          />
        </LineChart>
      </ResponsiveContainer>
    </div>
  )
}
