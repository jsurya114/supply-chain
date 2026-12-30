// RiskOverview.jsx: the verdict at the top of the results: the gauge, and one or two
// plain sentences saying what the number means and what to do next.
// It never says "looking good" unless every check ran and nothing strong was found (canSayLooksGood in utils/alerts.js).
import { canSayLooksGood, checksSentence, hasStrongSigns } from '../../utils/alerts'
import Card from '../ui/Card'
import Gauge from '../ui/Gauge'

const ADVICE = {
  Critical: 'Fix this now. Start with the first suggestion below.',
  High: 'This needs attention soon. Start with the first suggestion below.',
  Medium: 'Worth fixing in your next round of updates.',
  Low: 'Looking good. Keep your packages up to date.',
}
const CHECK_ALERTS = 'Check the Alerts section below.'

// "Looking good" only when allowed. A Low score with strong signs points at the Alerts; with gaps it says nothing more
// (the sentence about the checks is already shown above it).
function adviceFor(label, summary, groups) {
  if (label !== 'Low') return ADVICE[label]
  if (canSayLooksGood(summary, groups)) return ADVICE.Low
  return hasStrongSigns(groups) ? CHECK_ALERTS : null
}

export default function RiskOverview({ summary, groups }) {
  const { project_score: score, project_label: label, vulnerable_packages: vulnerable, total_packages: total } = summary
  const checksSaid = checksSentence(summary, groups)
  const advice = adviceFor(label, summary, groups)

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
        {checksSaid && <p>{checksSaid}</p>}
        {advice && <p className="muted">{advice}</p>}
      </div>
    </Card>
  )
}
