// AlertsSection.jsx: the warning signs found for each package, in groups from most to least important:
//   Needs attention   malware, dangerous install script, look-alike name, brand-new package
//   Worth a look      weaker signs (a publisher change next to another sign lands here too)
//   Information       a publisher change on its own. Maintainers do hand packages over: it is not an accusation.
//   Not fully checked packages that could not be fully checked, and have no sign
// An old scan (checks not run) gets a clear note and a Re-scan button instead of an empty list.
import { ChevronDown, ChevronRight, CircleAlert, Info, ScanSearch, ShieldAlert, ShieldQuestion } from 'lucide-react'
import { useId, useState } from 'react'
import { checksSentence, safe, scoreText } from '../../utils/alerts'
import Badge from '../ui/Badge'
import Button from '../ui/Button'
import Card from '../ui/Card'
import PackageBreakdown from './PackageBreakdown'

const PAGE_SIZE = 10

const GROUPS = [
  { key: 'attention', title: 'Needs attention', icon: ShieldAlert, tag: 'Needs attention', intro: 'Check these first.' },
  { key: 'worth', title: 'Worth a look', icon: CircleAlert, tag: 'Worth a look', intro: 'Weaker signs. Often harmless, but worth a quick check.' },
  { key: 'info', title: 'Information', icon: Info, tag: 'Information', intro: 'Good to know. This is not a warning.' },
  { key: 'unchecked', title: 'Not fully checked', icon: ShieldQuestion, tag: 'Not fully checked', intro: 'We could not finish every check for these packages, so no result is shown for them. This is not a clean result.' },
]

function AlertItem({ pkg, groupKey }) {
  const [isOpen, setIsOpen] = useState(false)
  const detailsId = useId()
  const Chevron = isOpen ? ChevronDown : ChevronRight
  const reasons = pkg.flags ?? []

  return (
    <li className="alert-item">
      <button type="button" className="alert-toggle" aria-expanded={isOpen} aria-controls={isOpen ? detailsId : undefined} onClick={() => setIsOpen(!isOpen)}>
        <Chevron size={18} aria-hidden="true" />
        <span className="alert-name"><bdi className="mono">{safe(pkg.name)}@{safe(pkg.version)}</bdi></span>
      </button>
      <div className="alert-meta">
        {pkg.incomplete && groupKey !== 'unchecked' && <Badge>Not fully checked</Badge>}
        {pkg.incomplete && pkg.score === 0 ? <span className="small">Score {scoreText(pkg)}</span> : <Badge level={pkg.label}>{pkg.score} · {pkg.label}</Badge>}
      </div>
      {pkg.malicious && <p className="alert-malware-note"><strong>Confirmed malware report.</strong> See the red box at the top of the page.</p>}
      {reasons.length > 0 && (
        <ul className="alert-reasons">
          {reasons.map((flag) => <li key={flag.signal_id}>{safe(flag.reason)}</li>)}
        </ul>
      )}
      {groupKey === 'unchecked' && (pkg.incomplete_reasons ?? []).length > 0 && (
        <ul className="alert-reasons">
          {pkg.incomplete_reasons.map((reason) => <li key={reason}>{safe(reason)}</li>)}
        </ul>
      )}
      {isOpen && <div id={detailsId} className="alert-details"><PackageBreakdown pkg={pkg} /></div>}
    </li>
  )
}

function Group({ group, packages }) {
  const [shown, setShown] = useState(PAGE_SIZE)
  const headingId = useId()
  const Icon = group.icon
  if (packages.length === 0) return null
  const visible = packages.slice(0, shown)
  const hidden = packages.length - visible.length

  return (
    <section className={`alert-group alert-group--${group.key}`} aria-labelledby={headingId}>
      <h3 id={headingId} className="alert-group-title">
        <Icon size={18} aria-hidden="true" />
        {group.title} ({packages.length})
      </h3>
      <p className="muted small">{group.intro}</p>
      <ul className="alert-list">
        {visible.map((pkg) => <AlertItem key={pkg.key} pkg={pkg} groupKey={group.key} />)}
      </ul>
      {hidden > 0 && (
        <Button variant="secondary" icon={ChevronDown} onClick={() => setShown(shown + PAGE_SIZE)}>
          Show {Math.min(PAGE_SIZE, hidden)} more
        </Button>
      )}
    </section>
  )
}

export default function AlertsSection({ summary, groups }) {
  // Old scan: say so clearly, and offer a fresh scan. Never an empty list.
  if (!groups) {
    return (
      <Card title="Alerts">
        <div className="alerts-old">
          <p>
            <Info size={18} aria-hidden="true" className="alerts-old-icon" />
            <strong>Warning-sign checks were not run for this older scan.</strong>
          </p>
          <p className="muted">
            It shows known vulnerabilities only. Scan again to also check for malware reports, risky install scripts,
            look-alike names and package health.
          </p>
          <Button icon={ScanSearch} to="/">Re-scan</Button>
        </div>
      </Card>
    )
  }

  const sentence = checksSentence(summary, groups)
  const count = groups.attention.length + groups.worth.length + groups.info.length + groups.unchecked.length + groups.malware.length
  // Malware is shown in the red box at the top; it is listed here too, first, so the counts add up.
  const attention = [...groups.malware, ...groups.attention]

  return (
    <Card title="Alerts">
      <p className="section-intro muted">
        Warning signs are hints for a human to check, not proof that a package is bad. They are based on public package data.
      </p>
      {/* With alerts listed below, the groups say it all; the sentence is for the empty list. */}
      {sentence && count === 0 && <p className="alerts-sentence" role="status">{sentence}</p>}
      {count > 0 && (
        <div className="alert-groups">
          <Group group={GROUPS[0]} packages={attention} />
          <Group group={GROUPS[1]} packages={groups.worth} />
          <Group group={GROUPS[2]} packages={groups.info} />
          <Group group={GROUPS[3]} packages={groups.unchecked} />
        </div>
      )}
    </Card>
  )
}
