// RiskOverview.jsx: the verdict at the top of the results: the gauge, and one or two
// plain sentences saying what the number means and what to do next.
import Card from '../ui/Card'
import Gauge from '../ui/Gauge'

const ADVICE = {
  Critical: 'Fix this now. Start with the first suggestion below.',
  High: 'This needs attention soon. Start with the first suggestion below.',
  Medium: 'Worth fixing in your next round of updates.',
  Low: 'Looking good. Keep your packages up to date.',
}

export default function RiskOverview({ summary }) {
  const { project_score: score, project_label: label, vulnerable_packages: vulnerable, total_packages: total } = summary

  return (
    <Card className="risk-overview" aria-label="Project risk">
      <Gauge score={score} label={label} />
      <div className="risk-verdict">
        <h2>Project risk score</h2>
        <p>
          {vulnerable === 0
            ? 'None of your packages has a known vulnerability.'
            : `${vulnerable} of ${total} packages ${vulnerable === 1 ? 'has' : 'have'} a known vulnerability.`}
        </p>
        <p className="muted">{vulnerable === 0 ? ADVICE.Low : ADVICE[label]}</p>
      </div>
    </Card>
  )
}
