// ScanProgress.jsx: the progress board: which stage the scan is in right now.
import { isGithubSource } from '../utils/format'

const ALL_STEPS = [
  { stage: 'fetching_repository', text: 'Downloading the repository' },
  { stage: 'reading_dependencies', text: 'Reading dependencies' },
  { stage: 'checking_vulnerabilities', text: 'Checking vulnerabilities' },
  { stage: 'scoring', text: 'Scoring risk' },
]

export default function ScanProgress({ scan }) {
  // Uploaded files skip the download step.
  const steps = isGithubSource(scan.source) ? ALL_STEPS : ALL_STEPS.slice(1)
  const currentIndex = steps.findIndex((step) => step.stage === scan.stage) // -1 while still queued

  return (
    <div className="card progress-card" role="status" aria-live="polite">
      <h2>Scanning {scan.source}</h2>
      <ol className="progress-steps">
        {steps.map((step, index) => {
          const state = index < currentIndex ? 'done' : index === currentIndex ? 'active' : 'waiting'
          return (
            <li key={step.stage} className={`progress-step progress-${state}`}>
              <span className="progress-marker" aria-hidden="true">{state === 'done' ? '✓' : index + 1}</span>
              <span>{step.text}{state === 'active' ? '…' : ''}</span>
              <span className="visually-hidden">{state === 'done' ? ' (finished)' : state === 'active' ? ' (in progress)' : ' (waiting)'}</span>
            </li>
          )
        })}
      </ol>
      <p className="muted">This usually takes under a minute.</p>
    </div>
  )
}
