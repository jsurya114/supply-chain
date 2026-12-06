// Badge.jsx: a small pill. Two kinds:
//   <Badge level="High" />            a severity pill: colour + icon + WORD (never colour alone)
//   <Badge tone="neutral">Direct</Badge>   a plain tag (neutral or accent)
import { CircleAlert, Info, ShieldAlert, ShieldCheck, TriangleAlert } from 'lucide-react'
import { levelForLabel } from '../../utils/riskBands'

// Each severity gets its own icon, so the meaning does not depend on colour.
const SEVERITY_ICONS = {
  critical: ShieldAlert,
  high: TriangleAlert,
  medium: CircleAlert,
  low: ShieldCheck,
  unknown: Info,
}

export default function Badge({ level, tone = 'neutral', children }) {
  if (level) {
    const key = levelForLabel(level)
    const Icon = SEVERITY_ICONS[key]
    return (
      <span className={`ui-badge ui-badge--${key}`}>
        <Icon size={14} aria-hidden="true" />
        {level}
      </span>
    )
  }
  return <span className={`ui-badge ui-badge--${tone}`}>{children}</span>
}
