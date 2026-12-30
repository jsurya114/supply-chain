// Results.jsx: the dashboard for one scan. It can be in one of these states:
//   loading            grey placeholder shapes
//   couldn't load      no such scan, or the server can't be reached
//   still running      the scanning panel
//   failed             why it failed
//   finished           the verdict, summary cards, fixes and vulnerabilities
import { RotateCw, ScanSearch, ShieldCheck } from 'lucide-react'
import { useParams } from 'react-router-dom'
import { useScanPolling } from '../api/useScanPolling'
import Navbar from '../components/Navbar'
import AlertsSection from '../components/results/AlertsSection'
import DownloadReportButton from '../components/results/DownloadReportButton'
import CompareSection from '../components/results/CompareSection'
import ChecksNotice from '../components/results/ChecksNotice'
import FixSuggestions from '../components/results/FixSuggestions'
import MalwareBanner from '../components/results/MalwareBanner'
import RouteSection from '../components/results/RouteSection'
import ResultsSkeleton from '../components/results/ResultsSkeleton'
import RiskOverview from '../components/results/RiskOverview'
import SummaryCards from '../components/results/SummaryCards'
import VulnerabilityTable from '../components/results/VulnerabilityTable'
import ScanProgress from '../components/scan/ScanProgress'
import Alert from '../components/ui/Alert'
import Button from '../components/ui/Button'
import Card from '../components/ui/Card'
import { groupPackages, noVulnerabilitiesHeading, safe, signalsWereChecked } from '../utils/alerts'
import { formatDate } from '../utils/format'

export default function Results() {
  const { scanId } = useParams()
  const { scan, errorMessage } = useScanPolling(scanId)

  return (
    <>
      <Navbar />
      <main className="ui-container">
        {errorMessage && (
          <Problem title="Couldn't load this scan" message={errorMessage}>
            <Button icon={RotateCw} onClick={() => window.location.reload()}>Try again</Button>
            <Button variant="secondary" to="/">Start a new scan</Button>
          </Problem>
        )}

        {!errorMessage && !scan && <ResultsSkeleton />}

        {(scan?.status === 'queued' || scan?.status === 'running') && <ScanProgress scan={scan} />}

        {scan?.status === 'failed' && (
          <Problem title="The scan couldn't finish" message={scan.error_message}>
            <Button icon={ScanSearch} to="/">Try another scan</Button>
          </Problem>
        )}

        {scan?.status === 'completed' && <CompletedScan scan={scan} />}
      </main>
    </>
  )
}

// An error screen: what happened, and buttons for what to do next.
function Problem({ title, message, children }) {
  return (
    <Card className="problem">
      <h1>{title}</h1>
      <Alert tone="error">{message}</Alert>
      <div className="problem-actions">{children}</div>
    </Card>
  )
}

function CompletedScan({ scan }) {
  const hasVulnerabilities = scan.vulnerabilities.length > 0
  // null for an older scan: its warning-sign checks were never run, so there is nothing to group (and nothing to call clean)
  const groups = groupPackages(scan.summary, scan.packages)

  return (
    <div className="results-page">
      <header className="results-header">
        <div className="results-heading">
          <h1>{safe(scan.project_name)}</h1>
          <p className="muted">
            <span className="mono">{scan.source}</span> · scanned {formatDate(scan.completed_at)}
          </p>
        </div>
        <div className="results-actions">
          <DownloadReportButton scanId={scan.id} />
          <Button variant="secondary" icon={ScanSearch} to="/">New scan</Button>
        </div>
      </header>

      {scan.warning && <Alert tone="notice">{scan.warning}</Alert>}

      {/* A confirmed malware report is the most important thing on the page, so it comes first. */}
      {groups && <MalwareBanner packages={groups.malware} />}

      <RiskOverview summary={scan.summary} groups={groups} />
      <SummaryCards summary={scan.summary} fixes={scan.fixes} groups={groups} />
      {signalsWereChecked(scan.summary) && <ChecksNotice summary={scan.summary} />}
      <AlertsSection summary={scan.summary} groups={groups} />
      {Array.isArray(scan.packages) && <RouteSection summary={scan.summary} groups={groups} packages={scan.packages} />}
      <CompareSection scan={scan} />

      {hasVulnerabilities ? (
        <>
          <FixSuggestions fixes={scan.fixes} />
          <VulnerabilityTable vulnerabilities={scan.vulnerabilities} fixes={scan.fixes} packages={scan.packages} />
        </>
      ) : (
        <Card className="empty-state">
          <ShieldCheck size={48} className="empty-state-icon" aria-hidden="true" />
          <h2>{noVulnerabilitiesHeading(scan.summary, groups)}</h2>
          <p className="muted">New problems are reported every day, so scan again from time to time.</p>
        </Card>
      )}

      <p className="small muted disclaimer">
        Scores are risk estimates based on public vulnerability data (OSV.dev and FIRST.org EPSS) and on package facts
        from the npm registry, not proof that a package is unsafe or malicious. Results can differ slightly from <code>npm audit</code>, and very new vulnerabilities
        may be missing.
      </p>
    </div>
  )
}
