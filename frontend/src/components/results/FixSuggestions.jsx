// FixSuggestions.jsx: the to-do list of upgrades, most useful first.
// The backend has already put them in priority order; we just show them as cards.
import Badge from '../ui/Badge'
import Card from '../ui/Card'
import { buildFixCommand } from '../../utils/npmCommand'
import { bandForScore } from '../../utils/riskBands'
import CopyCommand from './CopyCommand'
import DependencyPath from './DependencyPath'

function FixCard({ fix }) {
  const command = buildFixCommand(fix)
  const unfixed = fix.unfixed_vulnerability_ids.length

  return (
    <li className="fix-card">
      <h3 className="fix-title">
        {fix.fixed_version ? (
          <>
            Upgrade <span className="mono">{fix.package_name}</span> from <span className="mono">{fix.current_version}</span> to{' '}
            <span className="mono">{fix.fixed_version}</span>
          </>
        ) : (
          <>
            No fix yet for <span className="mono">{fix.package_name}</span> <span className="mono">{fix.current_version}</span>
          </>
        )}
      </h3>

      <div className="fix-badges">
        <Badge level={bandForScore(fix.risk_score).label} />
        <Badge>{fix.is_direct ? 'Direct dependency' : 'Nested dependency'}</Badge>
      </div>

      {!fix.is_direct && <DependencyPath chain={fix.introduced_via} />}

      {command && <CopyCommand command={command} />}
      {command && !fix.is_direct && (
        <p className="small muted">This forces every copy of {fix.package_name} to the new version, so test your app afterwards.</p>
      )}
      {!fix.fixed_version && <p className="small muted">Consider replacing this package, or watch for an update.</p>}
      {fix.fixed_version && unfixed > 0 && (
        <p className="small muted">
          {unfixed === 1 ? '1 other problem has' : `${unfixed} other problems have`} no published fix.
        </p>
      )}
    </li>
  )
}

export default function FixSuggestions({ fixes }) {
  return (
    <Card title="Fix suggestions">
      <p className="muted section-intro">Do these in order: the first one removes the most risk.</p>
      <ol className="fix-grid">
        {fixes.map((fix) => (
          <FixCard key={`${fix.package_name}@${fix.current_version}`} fix={fix} />
        ))}
      </ol>
    </Card>
  )
}
