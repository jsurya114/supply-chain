// SummaryCards.jsx: the four headline numbers, each with its own icon.
// One column on small phones, two on tablets, four on wide screens (see results.css).
import { Package, ShieldAlert, TriangleAlert, Wrench } from 'lucide-react'
import Card from '../ui/Card'

export default function SummaryCards({ summary, fixes }) {
  const cards = [
    { title: 'Total dependencies', value: summary.total_packages, note: 'direct and nested', icon: Package },
    { title: 'Vulnerable packages', value: summary.vulnerable_packages, note: 'with a known issue', icon: TriangleAlert },
    { title: 'Critical issues', value: summary.critical_issues, note: 'severity 9.0 or higher', icon: ShieldAlert },
    // Counted here from the fix list: suggestions that have a version to upgrade to.
    { title: 'Fixes available', value: fixes.filter((fix) => fix.fixed_version).length, note: 'upgrades you can make now', icon: Wrench },
  ]

  return (
    <ul className="summary-grid" aria-label="Summary">
      {cards.map(({ title, value, note, icon: Icon }) => (
        <Card as="li" key={title} className="summary-tile">
          <Icon size={24} className="summary-tile-icon" aria-hidden="true" />
          <p className="summary-tile-title">{title}</p>
          <p className="summary-tile-value">{value}</p>
          <p className="summary-tile-note">{note}</p>
        </Card>
      ))}
    </ul>
  )
}
