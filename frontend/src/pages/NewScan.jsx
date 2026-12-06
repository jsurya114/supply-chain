// NewScan.jsx: start a scan (upload a file OR paste a GitHub link) and watch its progress.
// Three things can be on screen: the form, the scanning panel, or an error with "Try again".
// When the scan completes we move to the Results page.
import { ScanSearch } from 'lucide-react'
import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { startFileScan, startGithubScan } from '../api/scans'
import { useScanPolling } from '../api/useScanPolling'
import DropZone from '../components/scan/DropZone'
import ScanProgress from '../components/scan/ScanProgress'
import Navbar from '../components/Navbar'
import Alert from '../components/ui/Alert'
import Button from '../components/ui/Button'
import Card from '../components/ui/Card'
import Input from '../components/ui/Input'
import { checkDependencyFile, checkGithubUrl } from '../utils/validation'

export default function NewScan() {
  const navigate = useNavigate()
  const [file, setFile] = useState(null)
  const [githubUrl, setGithubUrl] = useState('')
  const [fileError, setFileError] = useState('')
  const [urlError, setUrlError] = useState('')
  const [formError, setFormError] = useState('')
  const [isStarting, setIsStarting] = useState(false)
  const [scanId, setScanId] = useState(null)
  const [pendingSource, setPendingSource] = useState('') // what we are scanning, shown until the backend answers
  const { scan, errorMessage: pollingError } = useScanPolling(scanId)

  useEffect(() => {
    if (scan?.status === 'completed') navigate(`/scan/${scan.id}`)
  }, [scan, navigate])

  // A file and a link exclude each other, so there is never doubt about what gets scanned.
  function handleFileChosen(chosenFile) {
    const problem = checkDependencyFile(chosenFile)
    setFileError(problem)
    setFormError('')
    if (problem) return
    setFile(chosenFile)
    setGithubUrl('')
    setUrlError('')
  }

  function handleUrlChange(event) {
    setGithubUrl(event.target.value)
    setUrlError('')
    setFormError('')
    if (event.target.value) {
      setFile(null)
      setFileError('')
    }
  }

  async function handleSubmit(event) {
    event.preventDefault()
    setFormError('')

    if (!file && !githubUrl.trim()) {
      setFormError('Add a file or paste a GitHub link to start.')
      return
    }
    if (!file) {
      const problem = checkGithubUrl(githubUrl)
      setUrlError(problem)
      if (problem) {
        document.getElementById('github-url')?.focus()
        return
      }
    }

    setIsStarting(true)
    try {
      const started = file ? await startFileScan(file) : await startGithubScan(githubUrl.trim())
      setPendingSource(file ? file.name : githubUrl.trim())
      setScanId(started.scan_id)
    } catch (error) {
      setFormError(error.message)
    } finally {
      setIsStarting(false)
    }
  }

  function startOver() {
    setScanId(null)
    setPendingSource('')
    setFormError('')
  }

  const failureMessage = scan?.status === 'failed' ? scan.error_message : pollingError
  const isScanning = scanId !== null && !failureMessage

  return (
    <>
      <Navbar />
      <main className="ui-container scan-page">
        <header className="scan-intro">
          <h1>New scan</h1>
          <p className="muted">Drop in your dependency file, or point us at a public repository.</p>
        </header>

        {isScanning && <ScanProgress scan={scan ?? { source: pendingSource, stage: null }} />}

        {failureMessage && (
          <Card title="The scan couldn't finish">
            <div className="scan-failure">
              <Alert tone="error">{failureMessage}</Alert>
              <Button onClick={startOver}>Try again</Button>
            </div>
          </Card>
        )}

        {scanId === null && (
          <Card as="form" className="scan-form-card" onSubmit={handleSubmit} noValidate>
            {formError && <Alert tone="error">{formError}</Alert>}

            <DropZone file={file} error={fileError} onFileChosen={handleFileChosen} onFileRemoved={() => setFile(null)} />

            <div className="scan-divider" role="separator">
              <span>or paste a GitHub URL</span>
            </div>

            <Input
              id="github-url"
              label="Public GitHub repository"
              type="url"
              placeholder="https://github.com/owner/repository"
              hint="Only package.json and package-lock.json are read."
              value={githubUrl}
              error={urlError}
              onChange={handleUrlChange}
            />

            <Button type="submit" icon={ScanSearch} isLoading={isStarting} className="scan-submit">
              {isStarting ? 'Starting…' : 'Scan project'}
            </Button>
          </Card>
        )}
      </main>
    </>
  )
}
