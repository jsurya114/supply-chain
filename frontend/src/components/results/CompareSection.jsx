// CompareSection.jsx: "Compare with previous scan". The previous scan is the one of the same project name just before
// this one. Looking it up is cheap (the history list); loading it and comparing happens only when you press the button.
// Result: the score change in words, upgrades as one plain line each, then New, Fixed, Unchanged, and
// "Could not compare" (a problem is never called fixed because a check failed).
import { CircleCheck, CircleHelp, CirclePlus, Equal, GitCompareArrows, RotateCw } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { fetchScan, fetchScansForTrend } from '../../api/scans'
import { safe } from '../../utils/alerts'
import { compareScans, upgradeSentence } from '../../utils/compareScans'
import { formatDate } from '../../utils/format'
import { previousScanOf } from '../../utils/trend'
import Alert from '../ui/Alert'
import Button from '../ui/Button'
import Card from '../ui/Card'
import CompareList from './CompareList'

function Upgrades({ upgrades }) {
  if (upgrades.length === 0) return null
  return (
    <section className="compare-group" aria-labelledby="compare-upgrades">
      <h3 id="compare-upgrades" className="compare-group-title"><GitCompareArrows size={18} aria-hidden="true" />Upgraded packages ({upgrades.length})</h3>
      <ul className="compare-items">
        {upgrades.map((upgrade) => (
          <li key={upgrade.fromKey} className="compare-item compare-upgrade">
            <details>
              <summary>{safe(upgradeSentence(upgrade))}</summary>
              {upgrade.fixed.length + upgrade.introduced.length > 0 && (
                <ul className="compare-sub">
                  {upgrade.fixed.map((problem) => <li key={problem.key}>Fixed: {safe(problem.text)}</li>)}
                  {upgrade.introduced.map((problem) => <li key={problem.key}>New: {safe(problem.text)}</li>)}
                </ul>
              )}
            </details>
          </li>
        ))}
      </ul>
    </section>
  )
}

export default function CompareSection({ scan }) {
  const [previous, setPrevious] = useState(undefined) // undefined = looking, null = there is none, otherwise a history item
  const [lookupError, setLookupError] = useState('')
  const [phase, setPhase] = useState('idle') // idle, loading, done, error
  const [result, setResult] = useState(null)
  const [errorMessage, setErrorMessage] = useState('')
  const [notInList, setNotInList] = useState(false)
  const headingRef = useRef(null)

  useEffect(() => {
    let isStillWanted = true
    fetchScansForTrend()
      .then((page) => {
        if (!isStillWanted) return
        setNotInList(!page.scans.some((item) => item.id === scan.id))
        setPrevious(previousScanOf(page.scans, scan.id))
      })
      .catch((error) => isStillWanted && setLookupError(error.message))
    return () => { isStillWanted = false }
  }, [scan.id])

  useEffect(() => {
    if (phase === 'done') headingRef.current?.focus() // so the keyboard and screen readers land on the answer
  }, [phase])

  async function compare() {
    setPhase('loading')
    setErrorMessage('')
    try {
      const earlier = await fetchScan(previous.id)
      if (earlier.status !== 'completed') throw new Error('The previous scan is not finished, so it cannot be compared.')
      setResult(compareScans(earlier, scan))
      setPhase('done')
    } catch (error) {
      setErrorMessage(error.message)
      setPhase('error')
    }
  }

  let body
  if (lookupError) body = <Alert tone="notice">{`The previous scan could not be looked up. ${lookupError}`}</Alert>
  else if (previous === undefined) body = <p className="muted" role="status">Looking for the previous scan…</p>
  else if (previous === null) {
    body = <p>{notInList ? 'This scan is older than your latest 100 scans, so it cannot be compared here.' : 'This is the first scan of this project, so there is nothing to compare with yet.'}</p>
  } else if (phase !== 'done') {
    body = (
      <>
        <p className="muted">The previous scan of <strong>{safe(scan.project_name)}</strong> was made on {formatDate(previous.created_at)}.</p>
        <Button icon={GitCompareArrows} isLoading={phase === 'loading'} onClick={compare}>
          {phase === 'error' ? 'Try again' : `Compare with previous scan (${formatDate(previous.created_at)})`}
        </Button>
        {phase === 'error' && <Alert tone="error">{errorMessage}</Alert>}
      </>
    )
  } else {
    const nothing = result.newProblems.length + result.fixed.length + result.unchanged.length + result.couldNotCompare.length + result.upgrades.length === 0
    body = (
      <div className="compare-result">
        <h3 tabIndex={-1} ref={headingRef}>Compared with the scan of {formatDate(previous.created_at)}</h3>
        <p><Link to={`/scan/${previous.id}`}>Open the previous scan</Link></p>
        <p className="compare-score">{result.scoreText}</p>
        {result.notes.map((note) => <Alert key={note} tone="notice">{note}</Alert>)}
        <ul className="compare-counts" aria-label="Summary of changes">
          <li>New: {result.newProblems.length}</li>
          <li>Fixed: {result.fixed.length + result.upgrades.reduce((sum, upgrade) => sum + upgrade.fixed.length, 0)}</li>
          <li>Unchanged: {result.unchanged.length}</li>
          <li>Could not compare: {result.couldNotCompare.length}</li>
        </ul>
        {nothing && <p>Nothing changed between the two scans.</p>}
        <Upgrades upgrades={result.upgrades} />
        <CompareList title="New" icon={CirclePlus} intro="Found in this scan, not in the previous one." problems={result.newProblems} />
        <CompareList title="Fixed" icon={CircleCheck} intro="Found in the previous scan and gone now, and the package was fully checked this time." problems={result.fixed} />
        <CompareList title="Could not compare" icon={CircleHelp} intro="These were in the previous scan, but this time the package was not fully checked, so we cannot say they are gone." problems={result.couldNotCompare} />
        <CompareList title="Unchanged" icon={Equal} problems={result.unchanged} />
        <Button variant="secondary" icon={RotateCw} onClick={() => { setPhase('idle'); setResult(null) }}>Close the comparison</Button>
      </div>
    )
  }

  return <Card title="Compare with previous scan">{body}</Card>
}
