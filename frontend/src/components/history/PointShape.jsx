// PointShape.jsx: one point of the trend chart. The SHAPE tells the kind, the colour is the single accent colour.
export function PointShape({ kind, cx, cy, size = 6 }) {
  if (kind === 'older') return <circle cx={cx} cy={cy} r={size} fill="var(--color-card)" stroke="var(--color-accent)" strokeWidth={2.5} />
  if (kind === 'incomplete') {
    const reach = size + 2
    return <polygon points={`${cx},${cy - reach} ${cx + reach},${cy} ${cx},${cy + reach} ${cx - reach},${cy}`} fill="var(--color-accent)" stroke="var(--color-card)" strokeWidth={1.5} />
  }
  return <circle cx={cx} cy={cy} r={size} fill="var(--color-accent)" stroke="var(--color-card)" strokeWidth={1.5} />
}

