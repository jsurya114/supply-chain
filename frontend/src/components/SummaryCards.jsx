// SummaryCards.jsx: the three headline numbers.
// (Part 2 adds a fourth card: suspicious packages.)
export default function SummaryCards({ summary }) {
  const cards = [
    { title: 'Total dependencies', value: summary.total_packages, note: 'direct and transitive' },
    { title: 'Vulnerable packages', value: summary.vulnerable_packages, note: 'with at least one known issue' },
    { title: 'Critical issues', value: summary.critical_issues, note: 'severity 9.0 or higher' },
  ]

  return (
    <div className="summary-cards">
      {cards.map((card) => (
        <div key={card.title} className="card summary-card">
          <p className="summary-title">{card.title}</p>
          <p className="summary-value">{card.value}</p>
          <p className="summary-note">{card.note}</p>
        </div>
      ))}
    </div>
  )
}
