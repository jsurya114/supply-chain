// FixSuggestions.jsx: the to-do list of upgrades, most useful first.
// The backend has already put them in priority order; we just show them.
import SeverityBadge from './SeverityBadge'
import { formatChain } from '../utils/format'

function labelForScore(score) {
  if (score >= 80) return 'Critical'
  if (score >= 60) return 'High'
  if (score >= 30) return 'Medium'
  return 'Low'
}

export default function FixSuggestions({ fixes }) {
  return (
    <section className="card" aria-labelledby="fixes-heading">
      <h2 id="fixes-heading">Fix suggestions</h2>
      <p className="section-note">Do these in order: the first one removes the most risk.</p>

      {fixes.length === 0 ? (
        <p>Nothing to fix. No known vulnerabilities were found.</p>
      ) : (
        <ol className="fix-list">
          {fixes.map((fix) => (
            <li key={`${fix.package_name}@${fix.current_version}`} className="fix-item">
              <div className="fix-header">
                <strong>{fix.package_name}</strong>
                <SeverityBadge label={labelForScore(fix.risk_score)} />
                <span className="tag">{fix.is_direct ? 'Direct dependency' : 'Transitive dependency'}</span>
              </div>
              <p>{fix.action}</p>
              {!fix.is_direct && <p className="muted">Path: {formatChain(fix.introduced_via)}</p>}
            </li>
          ))}
        </ol>
      )}
    </section>
  )
}
