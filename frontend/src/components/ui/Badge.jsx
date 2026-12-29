// Badge.jsx: a small pill. Two kinds:
//   <Badge level="High" />            a severity pill: colour + icon + WORD (never colour alone)
//   <Badge level="High">64 · High</Badge>   the same pill with its own text
//   <Badge>Direct</Badge>             a plain grey tag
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

export default function Badge({ level, children }) {
  if (level) {
    const key = levelForLabel(level)
    const Icon = SEVERITY_ICONS[key]
    return (
      <span className={`ui-badge ui-badge--${key}`}>
        <Icon size={14} aria-hidden="true" />
        {children ?? level}
      </span>
    )
  }
  return <span className="ui-badge ui-badge--neutral">{children}</span>
}
