// DownloadReportButton.jsx: downloads the PDF report of a finished scan.
// States: ready, "Preparing the PDF" (the button is busy and says so), and an error message the user can read and retry from.
// A real button, so Enter and Space work, and the target is 44px high (the shared Button).
import { FileDown } from 'lucide-react'
import { useRef, useState } from 'react'
import { downloadScanReport } from '../../api/scans'
import { saveBlob } from '../../utils/saveFile'
import Alert from '../ui/Alert'
import Button from '../ui/Button'

export default function DownloadReportButton({ scanId, variant = 'secondary' }) {
  const [isLoading, setIsLoading] = useState(false)
  const [errorMessage, setErrorMessage] = useState('')
  const [doneMessage, setDoneMessage] = useState('')
  const isBusy = useRef(false) // a second click (or Enter) while one is running does nothing
  const buttonRef = useRef(null)

  async function download() {
    if (isBusy.current) return
    isBusy.current = true
    setIsLoading(true)
    setErrorMessage('')
    setDoneMessage('')
    try {
      const { blob, fileName } = await downloadScanReport(scanId)
      saveBlob(blob, fileName)
      setDoneMessage(`The PDF report was downloaded as ${fileName}.`)
    } catch (error) {
      setErrorMessage(`The PDF report could not be made. ${error.message}`)
    } finally {
      isBusy.current = false
      setIsLoading(false)
      // The button was disabled while busy, so a keyboard user's focus may have dropped: put it back.
      requestAnimationFrame(() => document.activeElement === document.body && buttonRef.current?.focus())
    }
  }

  return (
    <div className="download-report">
      <Button ref={buttonRef} variant={variant} icon={FileDown} isLoading={isLoading} onClick={download}>
        {isLoading ? 'Preparing the PDF…' : 'Download PDF report'}
      </Button>
      <p className="visually-hidden" role="status">{isLoading ? 'Preparing the PDF report.' : doneMessage}</p>
      {errorMessage && <Alert tone="error">{errorMessage}</Alert>}
    </div>
  )
}
