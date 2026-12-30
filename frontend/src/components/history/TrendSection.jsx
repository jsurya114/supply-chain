// TrendSection.jsx: the "risk over time" card at the top of the History page.
// Scans are grouped by project NAME; pick a project to see its line. States:
//   loading / couldn't load   (the list below still works)
//   no finished scans         nothing is shown
//   one finished scan         a single score card, never an empty chart
//   two or more               the chart, a legend, and a table of the same numbers
import { ChevronDown, ChevronRight, RotateCw, ScanSearch } from 'lucide-react'
import { lazy, Suspense, useEffect, useMemo, useState } from 'react'
import { fetchScansForTrend } from '../../api/scans'
import { safe } from '../../utils/alerts'
import { formatDate } from '../../utils/format'
import { chartState, groupByProject, KIND_WORDS, leftOutCount, trendPoints } from '../../utils/trend'
import Alert from '../ui/Alert'
import Badge from '../ui/Badge'
import Button from '../ui/Button'
import Card from '../ui/Card'
import PointsTable from './PointsTable'
import { PointShape } from './PointShape'

const TrendChart = lazy(() => import('./TrendChart')) // the chart library is only loaded when a chart is shown
const MAX_SCANS = 100

function Legend({ kinds }) {
  return (
    <ul className="trend-legend" aria-label="How to read the points">
      {['checked', 'older', 'incomplete'].filter((kind) => kinds.has(kind)).map((kind) => (
        <li key={kind}>
          <svg width="20" height="20" viewBox="0 0 20 20" aria-hidden="true"><PointShape kind={kind} cx={10} cy={10} size={5} /></svg>
          {KIND_WORDS[kind]}
        </li>
      ))}
    </ul>
  )
}

export default function TrendSection() {
  const [data, setData] = useState(null) // { scans, total }
  const [loadError, setLoadError] = useState('')
  const [attempt, setAttempt] = useState(0)
  const [projectName, setProjectName] = useState(null)
  const [isTableOpen, setIsTableOpen] = useState(false)

  useEffect(() => {
    let isStillWanted = true
    fetchScansForTrend()
      .then((page) => isStillWanted && setData(page))
      .catch((error) => isStillWanted && setLoadError(error.message))
    return () => { isStillWanted = false }
  }, [attempt])

  const groups = useMemo(() => (data ? groupByProject(data.scans) : []), [data])
  const group = groups.find((candidate) => candidate.name === projectName) ?? groups[0]
  const points = useMemo(() => (group ? trendPoints(group.scans) : []), [group])
  const state = chartState(points)

  if (loadError) {
    return (
      <Card title="Risk over time">
        <Alert tone="error">{`The trend could not be loaded. ${loadError}`}</Alert>
        <Button variant="secondary" icon={RotateCw} onClick={() => { setLoadError(''); setAttempt(attempt + 1) }}>Try again</Button>
      </Card>
    )
  }
  if (!data) return <Card title="Risk over time" aria-busy="true"><span className="bone bone--row" /><p className="visually-hidden" role="status">Loading the trend…</p></Card>
  if (state === 'none') return null // no finished scan yet: the list below says what there is

  const kinds = new Set(points.map((point) => point.kind))
  const leftOut = leftOutCount(data.scans)
  const first = points[0]
  const last = points[points.length - 1]
  const chartSummary = `Line chart of the risk score for ${safe(group.name)} over ${points.length} scans, from ${first.score} on ${formatDate(first.date)} to ${last.score} on ${formatDate(last.date)}. The table below has every value.`

  return (
    <Card title="Risk over time">
      <div className="trend-picker ui-field">
        <label htmlFor="trend-project" className="ui-label">Project</label>
        <select id="trend-project" className="ui-input" value={group.name} onChange={(event) => { setProjectName(event.target.value); setIsTableOpen(false) }}>
          {groups.map((candidate) => (
            <option key={candidate.name} value={candidate.name}>{safe(candidate.name)} ({candidate.scans.length} {candidate.scans.length === 1 ? 'scan' : 'scans'})</option>
          ))}
        </select>
        <p className="ui-field-hint">Scans are grouped by project name. Two different projects with the same name are shown together.</p>
      </div>

      {state === 'one' && (
        <div className="trend-single">
          <p className="trend-single-score">{last.score}</p>
          <div>
            <p><Badge level={last.label}>{last.label}</Badge> <span className="muted">scanned {formatDate(last.date)}</span></p>
            <p className="muted">{KIND_WORDS[last.kind]}</p>
            <p>This is the only finished scan of this project. Scan it again to see a trend.</p>
            <Button icon={ScanSearch} to="/">New scan</Button>
          </div>
        </div>
      )}

      {state === 'trend' && (
        <>
          <Suspense fallback={<span className="bone bone--row" />}>
            <TrendChart points={points} summary={chartSummary} />
          </Suspense>
          <Legend kinds={kinds} />
          {(kinds.has('older') || kinds.has('incomplete')) && (
            <p className="small muted">
              Older scans were made before the warning-sign checks existed, so their score uses vulnerabilities only. A scan with packages that were not fully checked may show a score that is too low.
            </p>
          )}
          <button type="button" className="trend-table-toggle" aria-expanded={isTableOpen} aria-controls="trend-table" onClick={() => setIsTableOpen(!isTableOpen)}>
            {isTableOpen ? <ChevronDown size={18} aria-hidden="true" /> : <ChevronRight size={18} aria-hidden="true" />}
            {isTableOpen ? 'Hide the scores as a table' : 'Show the scores as a table'}
          </button>
          {isTableOpen && <div id="trend-table"><PointsTable points={points} projectName={group.name} /></div>}
        </>
      )}

      {leftOut > 0 && <p className="small muted">{leftOut} {leftOut === 1 ? 'scan' : 'scans'} not finished (failed or still running) {leftOut === 1 ? 'is' : 'are'} left out of the chart.</p>}
      {data.total > MAX_SCANS && <p className="small muted">Showing your latest {MAX_SCANS} scans.</p>}
    </Card>
  )
}
