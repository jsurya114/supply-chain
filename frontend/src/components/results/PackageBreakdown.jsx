// PackageBreakdown.jsx: the inside of an opened row: how the package score was built, the warning signs with their
// reasons, and why a package was not fully checked. Everything is plain text (it comes from outside).
import { safe } from '../../utils/alerts'

const CATEGORY_WORDS = { behaviour: 'Install script', typosquat: 'Look-alike name', health: 'Package health' }

export default function PackageBreakdown({ pkg }) {
  const parts = pkg.score_parts ?? []
  const flags = pkg.flags ?? []
  const reasons = pkg.incomplete_reasons ?? []

  return (
    <div className="breakdown">
      <section>
        <h3>How the score was built</h3>
        {parts.length === 0 ? (
          <p className="muted small">Nothing added to this score.</p>
        ) : (
          <ul className="breakdown-list">
            {parts.map((part) => (
              <li key={part.label}>
                <span><strong>{safe(part.label)}</strong> <span className="muted small">{safe(part.detail)}</span></span>
                <span className="mono">+{part.points}</span>
              </li>
            ))}
          </ul>
        )}
      </section>

      {flags.length > 0 && (
        <section>
          <h3>Warning signs</h3>
          <ul className="breakdown-flags">
            {flags.map((flag) => (
              <li key={flag.signal_id}>
                <strong>{CATEGORY_WORDS[flag.category] ?? 'Other'}:</strong> {safe(flag.reason)}
              </li>
            ))}
          </ul>
        </section>
      )}

      {reasons.length > 0 && (
        <section>
          <h3>Not fully checked</h3>
          <ul className="breakdown-flags">
            {reasons.map((reason) => <li key={reason}>{safe(reason)}</li>)}
          </ul>
        </section>
      )}
    </div>
  )
}
