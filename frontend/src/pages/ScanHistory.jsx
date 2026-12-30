// ScanHistory.jsx: every scan you have run, newest first. It can be in one of these states:
//   loading         grey placeholder shapes
//   couldn't load   the server can't be reached
//   empty           you haven't scanned anything yet
//   list            your scans, 20 at a time, with "Show more"
import { ChevronDown, FolderSearch, RotateCw, ScanSearch } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { deleteScan, fetchScanHistory } from '../api/scans'
import HistoryRow from '../components/history/HistoryRow'
import HistorySkeleton from '../components/history/HistorySkeleton'
import TrendSection from '../components/history/TrendSection'
import Navbar from '../components/Navbar'
import Alert from '../components/ui/Alert'
import Button from '../components/ui/Button'
import Card from '../components/ui/Card'

const COLUMNS = ['Project', 'Date', 'Risk', 'Vulnerable', 'Actions']

export default function ScanHistory() {
  const [scans, setScans] = useState(null) // null means "not loaded yet"
  const [total, setTotal] = useState(0) // how many scans you have, including ones not shown yet
  const [loadError, setLoadError] = useState('')
  const [moreError, setMoreError] = useState('')
  const [isLoadingMore, setIsLoadingMore] = useState(false)
  const [attempt, setAttempt] = useState(0) // "Try again" changes this, which loads the list again
  const pageRef = useRef(null)
  const rowToFocus = useRef(null)

  useEffect(() => {
    let isStillWanted = true // false once the user has left the page
    fetchScanHistory()
      .then((page) => {
        if (!isStillWanted) return
        setScans(page.scans)
        setTotal(page.total)
      })
      .catch((error) => {
        if (isStillWanted) setLoadError(error.message)
      })
    return () => {
      isStillWanted = false
    }
  }, [attempt])

  // After "Show more" or a delete, put the keyboard on a sensible row. Without this a
  // keyboard user would be thrown back to the top, because their button has gone.
  useEffect(() => {
    if (rowToFocus.current === null) return
    const links = pageRef.current.querySelectorAll('.history-view')
    const target = links[Math.min(rowToFocus.current, links.length - 1)] ?? pageRef.current.querySelector('h1')
    target.focus()
    rowToFocus.current = null
  }, [scans])

  function tryAgain() {
    setLoadError('')
    setAttempt(attempt + 1)
  }

  async function showMore() {
    setIsLoadingMore(true)
    setMoreError('')
    try {
      const page = await fetchScanHistory(scans.length) // skip the ones we already have
      rowToFocus.current = scans.length // the first of the new rows
      // A scan started in another tab shifts the list by one, so drop any we already show.
      setScans((shown) => [...shown, ...page.scans.filter((scan) => !shown.some((old) => old.id === scan.id))])
      setTotal(page.total)
    } catch (error) {
      setMoreError(error.message)
    } finally {
      setIsLoadingMore(false)
    }
  }

  // Throws if the server refuses, so the row can show why.
  async function handleDelete(scanId) {
    try {
      await deleteScan(scanId)
    } catch (error) {
      if (error.status !== 404) throw error // 404: already deleted somewhere else, so just remove it
    }
    rowToFocus.current = scans.findIndex((scan) => scan.id === scanId) // the row that moves up into its place
    setScans((shown) => shown.filter((scan) => scan.id !== scanId))
    setTotal((count) => count - 1)
  }

  return (
    <>
      <Navbar />
      <main className="ui-container history-page" ref={pageRef}>
        <header>
          <h1 tabIndex={-1}>Scan history</h1>
          <p className="muted">Every scan you have run, newest first.</p>
        </header>

        {loadError && (
          <Card className="problem">
            <h2>Couldn't load your history</h2>
            <Alert tone="error">{loadError}</Alert>
            <div className="problem-actions">
              <Button icon={RotateCw} onClick={tryAgain}>Try again</Button>
            </div>
          </Card>
        )}

        {!loadError && scans === null && <HistorySkeleton />}

        {scans !== null && total === 0 && (
          <Card className="empty-state">
            <FolderSearch size={48} className="empty-state-icon" aria-hidden="true" />
            <h2>No scans yet. Run your first scan.</h2>
            <Button icon={ScanSearch} to="/">New scan</Button>
          </Card>
        )}

        {scans !== null && total > 0 && <TrendSection />}

        {scans !== null && total > 0 && (
          <Card>
            <table role="table" className="history-list" aria-label="Your scans">
              <thead role="rowgroup">
                <tr role="row">
                  {COLUMNS.map((column) => (
                    <th role="columnheader" scope="col" key={column}>{column}</th>
                  ))}
                </tr>
              </thead>
              <tbody role="rowgroup">
                {scans.map((scan) => (
                  <HistoryRow key={scan.id} scan={scan} columnCount={COLUMNS.length} onDelete={handleDelete} />
                ))}
              </tbody>
            </table>

            {moreError && <Alert tone="error">{moreError}</Alert>}
            <div className="history-more">
              <p className="muted" role="status">Showing {scans.length} of {total}</p>
              {scans.length < total && (
                <Button variant="secondary" icon={ChevronDown} isLoading={isLoadingMore} onClick={showMore}>
                  Show more
                </Button>
              )}
            </div>
          </Card>
        )}
      </main>
    </>
  )
}
