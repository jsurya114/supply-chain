// HistorySkeleton.jsx: grey placeholder rows shown while the history is loading.
import Card from '../ui/Card'

export default function HistorySkeleton() {
  return (
    <div aria-busy="true">
      <p className="visually-hidden" role="status">Loading your scans…</p>
      <Card className="skeleton-lines" aria-hidden="true">
        {[1, 2, 3, 4, 5].map((number) => (
          <span key={number} className="bone bone--row" />
        ))}
      </Card>
    </div>
  )
}
