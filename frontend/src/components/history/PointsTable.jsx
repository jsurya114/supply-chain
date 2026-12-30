// PointsTable.jsx: the same points as the chart, as a plain table (the keyboard and screen-reader version).
import { safe } from '../../utils/alerts'
import { formatDate } from '../../utils/format'
import { KIND_WORDS } from '../../utils/trend'

export default function PointsTable({ points, projectName }) {
  return (
    <div className="trend-table-wrap">
      <table className="trend-table" aria-label={`Risk scores over time for ${safe(projectName)}`}>
        <thead>
          <tr>
            <th scope="col">Date</th>
            <th scope="col">Score</th>
            <th scope="col">Risk</th>
            <th scope="col">Vulnerable packages</th>
            <th scope="col">Checks</th>
          </tr>
        </thead>
        <tbody>
          {points.map((point) => (
            <tr key={point.id}>
              <td>{formatDate(point.date)}</td>
              <td>{point.score}</td>
              <td>{point.label}</td>
              <td>{point.vulnerable}</td>
              <td>{KIND_WORDS[point.kind]}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
