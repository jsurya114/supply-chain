// Results.jsx: the dashboard for one finished scan.
import { Link, useParams } from 'react-router-dom'
import { useScanPolling } from '../api/useScanPolling'
import FixSuggestions from '../components/FixSuggestions'
import Navbar from '../components/Navbar'
import RiskGauge from '../components/RiskGauge'
import ScanProgress from '../components/scan/ScanProgress'
import SummaryCards from '../components/SummaryCards'
import VulnerabilityTable from '../components/VulnerabilityTable'
import { formatDate } from '../utils/format'

export default function Results() {
  const { scanId } = useParams()
  const { scan, errorMessage } = useScanPolling(scanId)

  return (
    <>
      <Navbar />
      <main className="page">
        {errorMessage && (
          <div className="card" role="alert">
            <h1>Could not load this scan</h1>
            <p className="form-error">{errorMessage}</p>
            <Link to="/" className="button">Start a new scan</Link>
          </div>
        )}

        {!errorMessage && !scan && <p className="page-message">Loading the scan…</p>}

        {scan && (scan.status === 'queued' || scan.status === 'running') && <ScanProgress scan={scan} />}

        {scan?.status === 'failed' && (
          <div className="card" role="alert">
            <h1>The scan could not finish</h1>
            <p className="form-error">{scan.error_message}</p>
            <Link to="/" className="button">Try another scan</Link>
          </div>
        )}

        {scan?.status === 'completed' && <CompletedScan scan={scan} />}
      </main>
    </>
  )
}

function CompletedScan({ scan }) {
  return (
    <>
      <div className="results-header">
        <div>
          <h1>{scan.project_name}</h1>
          <p className="muted">{scan.source} · scanned {formatDate(scan.completed_at)}</p>
        </div>
        <Link to="/" className="button button-secondary">New scan</Link>
      </div>

      {scan.warning && <p className="notice" role="status">{scan.warning}</p>}

      <div className="results-top">
        <div className="card gauge-card">
          <h2>Project risk score</h2>
          <RiskGauge score={scan.summary.project_score} label={scan.summary.project_label} />
        </div>
        <SummaryCards summary={scan.summary} />
      </div>

      <FixSuggestions fixes={scan.fixes} />
      <VulnerabilityTable vulnerabilities={scan.vulnerabilities} />

      <p className="disclaimer">
        Scores are risk estimates based on public vulnerability data (OSV.dev and FIRST.org EPSS), not proof that
        a package is unsafe. Results can differ slightly from <code>npm audit</code>, and very new vulnerabilities
        may be missing.
      </p>
    </>
  )
}
