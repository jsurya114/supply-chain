// ScanProgress.jsx: the "scanning" panel. A radar on one side and a checklist on the other
// that ticks off as the backend finishes each stage:
//   Downloading the repository (GitHub scans only) > Reading dependencies > Checking vulnerabilities > Checking known
//   malware reports > Reading package facts > Looking for warning signs > Scoring
// It shows whatever stage the backend last reported, so a refresh or a second tab shows the same progress.
import { Check, LoaderCircle } from 'lucide-react'
import { isGithubSource } from '../../utils/format'
import Card from '../ui/Card'
import Radar from './Radar'

const ALL_STEPS = [
  { stage: 'fetching_repository', text: 'Downloading the repository' },
  { stage: 'reading_dependencies', text: 'Reading dependencies' },
  { stage: 'checking_vulnerabilities', text: 'Checking vulnerabilities' },
  { stage: 'checking_malware', text: 'Checking known malware reports' },
  { stage: 'reading_package_facts', text: 'Reading package facts' },
  { stage: 'looking_for_warning_signs', text: 'Looking for warning signs' },
  { stage: 'scoring', text: 'Scoring risk' },
]

// A step is "done", "active" (happening now) or "waiting".
function stateOfStep(index, activeIndex) {
  if (index < activeIndex) return 'done'
  if (index === activeIndex) return 'active'
  return 'waiting'
}

const STATE_WORDS = { done: 'finished', active: 'in progress', waiting: 'waiting' }

export default function ScanProgress({ scan }) {
  // Uploaded files have no download step.
  const steps = isGithubSource(scan.source) ? ALL_STEPS : ALL_STEPS.slice(1)
  // Before the backend reports a stage (still queued) we show the first step as the one starting.
  const foundIndex = steps.findIndex((step) => step.stage === scan.stage)
  const activeIndex = foundIndex === -1 ? 0 : foundIndex

  return (
    <Card className="scan-progress" aria-live="polite">
      <Radar />
      <div className="scan-progress-body">
        <h2>Scanning your project</h2>
        <p className="mono muted scan-progress-source">{scan.source}</p>

        <ol className="checklist">
          {steps.map((step, index) => {
            const state = stateOfStep(index, activeIndex)
            return (
              <li key={step.stage} className={`checklist-item checklist-item--${state}`}>
                <span className="checklist-marker" aria-hidden="true">
                  {state === 'done' && <Check size={14} strokeWidth={3} />}
                  {state === 'active' && <LoaderCircle size={14} className="ui-spinner" />}
                </span>
                <span>{step.text}</span>
                <span className="visually-hidden"> ({STATE_WORDS[state]})</span>
              </li>
            )
          })}
        </ol>

        <p className="muted small">This usually takes a minute or two.</p>
      </div>
    </Card>
  )
}
