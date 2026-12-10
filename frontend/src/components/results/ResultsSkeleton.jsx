// ResultsSkeleton.jsx: grey placeholder shapes shown while the results are loading.
// They sit where the real content will appear, so the page does not jump when it arrives.
import Card from '../ui/Card'

function Bone({ size }) {
  return <span className={`bone bone--${size}`} />
}

export default function ResultsSkeleton() {
  return (
    <div className="results-page" aria-busy="true">
      <p className="visually-hidden" role="status">Loading the scan…</p>
      <div className="skeleton-header" aria-hidden="true">
        <Bone size="title" />
        <Bone size="line" />
      </div>
      <Card className="risk-overview" aria-hidden="true">
        <Bone size="gauge" />
        <div className="skeleton-lines">
          <Bone size="line" />
          <Bone size="line" />
        </div>
      </Card>
      <div className="summary-grid" aria-hidden="true">
        {[1, 2, 3, 4].map((number) => (
          <Card key={number} className="skeleton-lines">
            <Bone size="line" />
            <Bone size="title" />
          </Card>
        ))}
      </div>
      <Card className="skeleton-lines" aria-hidden="true">
        {[1, 2, 3, 4, 5].map((number) => (
          <Bone key={number} size="row" />
        ))}
      </Card>
    </div>
  )
}
