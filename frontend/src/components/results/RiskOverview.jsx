// RiskOverview.jsx: the verdict at the top of the results: the gauge, and one or two
// plain sentences saying what the number means and what to do next.
// It never says "looking good" when some checks could not be done (see utils/alerts.js).
import { checksSentence, signalsWereChecked } from '../../utils/alerts'
import Card from '../ui/Card'
import Gauge from '../ui/Gauge'

const ADVICE = {
  Critical: 'Fix this now. Start with the first suggestion below.',
  High: 'This needs attention soon. Start with the first suggestion below.',
  Medium: 'Worth fixing in your next round of updates.',
  Low: 'Looking good. Keep your packages up to date.',
}

export default function RiskOverview({ summary, groups }) {
  const { project_score: score, project_label: label, vulnerable_packages: vulnerable, total_packages: total } = summary
  const incomplete = signalsWereChecked(summary) ? (summary.incomplete_packages ?? 0) : 0
  const checksSaid = checksSentence(summary, groups)
  // "Looking good" only if every check ran. Otherwise say what is missing instead.
  const advice = vulnerable === 0 ? ADVICE.Low : ADVICE[label]
  const canSayGood = (vulnerable === 0 ? label === 'Low' : false) && incomplete === 0 && signalsWereChecked(summary)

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
        {vulnerable !== 0 || canSayGood ? <p className="muted">{advice}</p> : null}
      </div>
    </Card>
  )
}
