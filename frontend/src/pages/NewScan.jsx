// NewScan.jsx: start a scan (GitHub link or uploaded file) and watch its progress.
// When the scan completes we move to the Results page.
import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { startFileScan, startGithubScan } from '../api/scans'
import { useScanPolling } from '../api/useScanPolling'
import Navbar from '../components/Navbar'
import ScanProgress from '../components/ScanProgress'
import { checkDependencyFile, checkGithubUrl } from '../utils/validation'

export default function NewScan() {
  const navigate = useNavigate()
  const [mode, setMode] = useState('github') // 'github' or 'file'
  const [githubUrl, setGithubUrl] = useState('')
  const [file, setFile] = useState(null)
  const [inputError, setInputError] = useState('')
  const [isStarting, setIsStarting] = useState(false)
  const [scanId, setScanId] = useState(null)
  const { scan, errorMessage: pollingError } = useScanPolling(scanId)

  useEffect(() => {
    if (scan?.status === 'completed') navigate(`/scan/${scan.id}`)
  }, [scan, navigate])

  async function handleSubmit(event) {
    event.preventDefault()
    const problem = mode === 'github' ? checkGithubUrl(githubUrl) : checkDependencyFile(file)
    setInputError(problem)
    if (problem) return

    setIsStarting(true)
    try {
      const started = mode === 'github' ? await startGithubScan(githubUrl.trim()) : await startFileScan(file)
      setScanId(started.scan_id)
    } catch (error) {
      setInputError(error.message)
    } finally {
      setIsStarting(false)
    }
  }

  function startOver() {
    setScanId(null)
    setInputError('')
  }

  const failureMessage = scan?.status === 'failed' ? scan.error_message : pollingError
  const isScanning = scanId !== null && !failureMessage

  return (
    <>
      <Navbar />
      <main className="page">
        <h1>New scan</h1>
        <p className="section-note">Check a project's npm dependencies for known vulnerabilities.</p>

        {isScanning && (scan ? <ScanProgress scan={scan} /> : <p className="page-message">Starting the scan…</p>)}

        {failureMessage && (
          <div className="card" role="alert">
            <h2>The scan could not finish</h2>
            <p className="form-error">{failureMessage}</p>
            <button type="button" className="button" onClick={startOver}>Try again</button>
          </div>
        )}

        {scanId === null && (
          <form className="card scan-form" onSubmit={handleSubmit} noValidate>
            <div className="tabs" role="tablist" aria-label="Scan source">
              <button type="button" role="tab" aria-selected={mode === 'github'} className="tab"
                onClick={() => { setMode('github'); setInputError('') }}>GitHub link</button>
              <button type="button" role="tab" aria-selected={mode === 'file'} className="tab"
                onClick={() => { setMode('file'); setInputError('') }}>Upload a file</button>
            </div>

            {mode === 'github' ? (
              <div className="form-field">
                <label htmlFor="github-url">Public GitHub repository</label>
                <input id="github-url" type="url" placeholder="https://github.com/owner/repository" value={githubUrl}
                  onChange={(event) => setGithubUrl(event.target.value)} aria-invalid={Boolean(inputError)} />
              </div>
            ) : (
              <div className="form-field">
                <label htmlFor="dependency-file">package.json or package-lock.json</label>
                <input id="dependency-file" type="file" accept=".json,application/json"
                  onChange={(event) => setFile(event.target.files[0] ?? null)} aria-invalid={Boolean(inputError)} />
                <p className="muted small">A lockfile gives exact versions. With only package.json we work them out with npm.</p>
              </div>
            )}

            {inputError && <p className="field-error" role="alert">{inputError}</p>}
            <button type="submit" className="button" disabled={isStarting}>
              {isStarting ? 'Starting…' : 'Scan'}
            </button>
          </form>
        )}
      </main>
    </>
  )
}
