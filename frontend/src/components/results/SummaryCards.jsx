// SummaryCards.jsx: the five headline numbers, each with its own icon.
// One column on small phones, two on tablets, three on small laptops, five on wide screens (see results.css).
// "Suspicious packages" counts only malware and "Needs attention". Weaker signs are a smaller line under it.
import { Package, ShieldAlert, ShieldQuestion, TriangleAlert, Wrench } from 'lucide-react'
import { suspiciousCounts } from '../../utils/alerts'
import Card from '../ui/Card'

export default function SummaryCards({ summary, fixes, groups }) {
  const counts = suspiciousCounts(groups) // null for an older scan: the checks were not run
  const cards = [
    { title: 'Total dependencies', value: summary.total_packages, note: 'direct and nested', icon: Package },
    { title: 'Vulnerable packages', value: summary.vulnerable_packages, note: 'with a known issue', icon: TriangleAlert },
    { title: 'Critical issues', value: summary.critical_issues, note: 'severity 9.0 or higher', icon: ShieldAlert },
    counts
      ? {
        title: 'Suspicious packages', value: counts.suspicious, icon: ShieldQuestion,
        note: 'malware or strong warning signs', extra: `+${counts.worthALook} worth a look`,
      }
      : { title: 'Suspicious packages', value: 'Not checked', icon: ShieldQuestion, note: 'older scan, checks not run', small: true },
    // Counted here from the fix list: suggestions that have a version to upgrade to.
    { title: 'Fixes available', value: fixes.filter((fix) => fix.fixed_version).length, note: 'upgrades you can make now', icon: Wrench },
  ]

  return (
    <ul className="summary-grid" aria-label="Summary">
      {cards.map(({ title, value, note, extra, small, icon: Icon }) => (
        <Card as="li" key={title} className="summary-tile">
          <Icon size={24} className="summary-tile-icon" aria-hidden="true" />
          <p className="summary-tile-title">{title}</p>
          <p className={small ? 'summary-tile-value summary-tile-value--text' : 'summary-tile-value'}>{value}</p>
          <p className="summary-tile-note">{note}</p>
          {extra && <p className="summary-tile-extra small">{extra}</p>}
        </Card>
      ))}
    </ul>
  )
}
