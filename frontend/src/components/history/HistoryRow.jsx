// HistoryRow.jsx: one past scan. A table row on wide screens, a card on phones (see history.css).
// Deleting takes two steps: the bin button asks "Delete this scan?", and only "Delete" does it.
import { FileDown, FileUp, GitBranch, Trash2 } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { downloadScanReport } from '../../api/scans'
import { formatDate } from '../../utils/format'
import { saveBlob } from '../../utils/saveFile'
import Alert from '../ui/Alert'
import Badge from '../ui/Badge'
import Button from '../ui/Button'
import IconButton from '../ui/IconButton'

// Score and label for a finished scan; a plain grey tag for one that has no score.
function Risk({ scan }) {
  if (scan.status === 'completed') {
    return (
      <span className="history-risk">
        <Badge level={scan.project_label}>{scan.project_score} · {scan.project_label}</Badge>
        {/* Only scans that ran the malware check can say this; older scans show nothing extra. */}
        {scan.malware_packages > 0 && <Badge level="Critical">Malware reported</Badge>}
      </span>
    )
  }
  return <Badge>{scan.status === 'failed' ? 'Failed' : 'Scanning'}</Badge>
}

export default function HistoryRow({ scan, columnCount, onDelete }) {
  const [isConfirming, setIsConfirming] = useState(false)
  const [isDeleting, setIsDeleting] = useState(false)
  const [errorMessage, setErrorMessage] = useState('')
  const [pdfState, setPdfState] = useState({ isLoading: false, error: '' })
  const binRef = useRef(null)
  const cancelRef = useRef(null)
  const wasConfirming = useRef(false)

  // Keyboard: opening the question moves to "Cancel" (the safe answer); closing it moves back to the bin.
  useEffect(() => {
    if (isConfirming) cancelRef.current.focus()
    else if (wasConfirming.current) binRef.current.focus()
    wasConfirming.current = isConfirming
  }, [isConfirming])

  function cancel() {
    setIsConfirming(false)
    setErrorMessage('')
  }

  async function confirmDelete() {
    setIsDeleting(true)
    setErrorMessage('')
    try {
      await onDelete(scan.id) // on success this row disappears
    } catch (error) {
      setErrorMessage(error.message)
      setIsDeleting(false)
    }
  }

  async function downloadPdf() {
    if (pdfState.isLoading) return
    setPdfState({ isLoading: true, error: '' })
    try {
      const { blob, fileName } = await downloadScanReport(scan.id)
      saveBlob(blob, fileName)
      setPdfState({ isLoading: false, error: '' })
    } catch (error) {
      setPdfState({ isLoading: false, error: `The PDF report could not be made. ${error.message}` })
    }
  }

  const SourceIcon = scan.source_type === 'github' ? GitBranch : FileUp
  const questionId = `delete-question-${scan.id}`
  // Several scans can share a name, so screen readers get the date too.
  const description = `${scan.project_name}, scanned ${formatDate(scan.created_at)}`

  return (
    <>
      <tr role="row" className="history-row">
        <td role="cell" className="history-cell-name">
          <span className="history-name">{scan.project_name}</span>
          <span className="history-source small muted">
            <SourceIcon size={16} aria-hidden="true" />
            {scan.source_type === 'github' ? 'GitHub' : 'Upload'}
          </span>
        </td>
        <td role="cell" data-label="Date">{formatDate(scan.created_at)}</td>
        <td role="cell" data-label="Risk"><Risk scan={scan} /></td>
        <td role="cell" data-label="Vulnerable packages">
          {scan.status === 'completed' ? scan.vulnerable_packages : '–'}
        </td>
        <td role="cell">
          <div className="history-actions">
            <Button variant="secondary" to={`/scan/${scan.id}`} className="history-view" aria-label={`View ${description}`}>
              View
            </Button>
            {scan.status === 'completed' && (
              <IconButton
                icon={FileDown}
                label={pdfState.isLoading ? `Preparing the PDF report for ${description}` : `Download PDF report for ${description}`}
                aria-busy={pdfState.isLoading || undefined}
                onClick={downloadPdf}
              />
            )}
            <IconButton
              ref={binRef}
              icon={Trash2}
              label={`Delete ${description}`}
              aria-expanded={isConfirming}
              onClick={() => (isConfirming ? cancel() : setIsConfirming(true))}
            />
          </div>
        </td>
      </tr>
      {pdfState.error && (
        <tr role="row" className="history-confirm-row">
          <td role="cell" colSpan={columnCount}><Alert tone="error">{pdfState.error}</Alert></td>
        </tr>
      )}
      {isConfirming && (
        <tr role="row" className="history-confirm-row">
          <td role="cell" colSpan={columnCount}>
            <div
              className="history-confirm"
              role="group"
              aria-labelledby={questionId}
              onKeyDown={(event) => event.key === 'Escape' && !isDeleting && cancel()}
            >
              <p id={questionId}>
                <strong>Delete this scan?</strong> <span className="muted">This can't be undone.</span>
              </p>
              <div className="history-confirm-buttons">
                <Button icon={Trash2} isLoading={isDeleting} onClick={confirmDelete}>Delete</Button>
                <Button ref={cancelRef} variant="secondary" disabled={isDeleting} onClick={cancel}>Cancel</Button>
              </div>
              {errorMessage && <Alert tone="error">{errorMessage}</Alert>}
            </div>
          </td>
        </tr>
      )}
    </>
  )
}
