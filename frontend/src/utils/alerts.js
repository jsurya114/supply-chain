// alerts.js: the rules for turning the scan's warning-sign data into what the page shows.
// Pure functions, no React, so `npm test` can check them.
//
// Rule that shapes this file ("never look clean"): data that is missing, partial or unchecked is never turned into
// "nothing found". An old scan (or one where `signals_checked` is not exactly true) is "not checked", not "no alerts".

// Warning signs that, on their own, put a package under "Needs attention".
export const STRONG_SIGNALS = ['install_script_dangerous', 'typosquat_lookalike_name', 'health_new_package']

// A publisher change alone is only information (maintainers do hand packages over).
export const PUBLISHER_CHANGE = 'health_publisher_changed'

const OSV_BASE = 'https://osv.dev/vulnerability/'
const ADVISORY_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,99}$/

// An osv.dev link for an id, or null when the id looks odd. Built here from the id, never taken from the data as is.
export function advisoryUrl(id) {
  return typeof id === 'string' && ADVISORY_ID.test(id) ? `${OSV_BASE}${encodeURIComponent(id)}` : null
}

// True only when the scan really ran the Part 2 checks. Missing, null or false all mean "not run".
export function signalsWereChecked(summary) {
  return summary?.signals_checked === true
}

// Which list one package belongs in: 'malware', 'attention', 'worth', 'info', or null (no alert).
//   malware    a confirmed malware report
//   attention  a strong flag (dangerous install script, look-alike name, brand-new package)
//   worth      any other flag. A publisher change next to another flag lands here, with both reasons.
//   info       a publisher change and nothing else
// A signal id this page does not know is treated as "worth", so a new signal is never silently hidden.
export function alertLevel(pkg) {
  if (pkg.malicious) return 'malware'
  const ids = (pkg.flags ?? []).map((flag) => flag.signal_id)
  if (ids.length === 0) return null
  if (ids.some((id) => STRONG_SIGNALS.includes(id))) return 'attention'
  if (ids.every((id) => id === PUBLISHER_CHANGE)) return 'info'
  return 'worth'
}

// Packages with no alert that were not fully checked.
export function isNotFullyChecked(pkg) {
  return pkg.incomplete === true
}

// Groups for the Alerts section. Returns null when the checks were not run (old scan): there is nothing to group.
export function groupPackages(summary, packages) {
  if (!signalsWereChecked(summary) || !Array.isArray(packages)) return null
  const groups = { malware: [], attention: [], worth: [], info: [], unchecked: [] }
  for (const pkg of packages) {
    const level = alertLevel(pkg)
    if (level) groups[level].push(pkg)
    else if (isNotFullyChecked(pkg)) groups.unchecked.push(pkg)
  }
  return groups
}

// The "Suspicious packages" card: counts only malware and "Needs attention". Weak flags are a smaller line.
export function suspiciousCounts(groups) {
  if (!groups) return null
  return { suspicious: groups.malware.length + groups.attention.length, worthALook: groups.worth.length }
}

const plural = (count, one, many) => `${count} ${count === 1 ? one : many}`

// The honest sentence about completeness. "No warning signs found in the checks that ran" is said only when
// nothing is incomplete; otherwise it says how many packages could not be fully checked.
export function checksSentence(summary, groups) {
  if (!signalsWereChecked(summary)) return 'Warning-sign checks were not run for this older scan.'
  const incomplete = summary.incomplete_packages ?? 0
  const flagged = groups ? groups.malware.length + groups.attention.length + groups.worth.length + groups.info.length : 0
  const gaps = incomplete > 0
    ? `${plural(incomplete, 'package', 'packages')} could not be fully checked, so this is not a clean result.`
    : ''
  if (flagged === 0) return incomplete > 0 ? gaps : 'No warning signs found in the checks that ran.'
  return incomplete > 0 ? gaps : ''
}

// The four counts, in plain words, each with a short "what this means". Only counts above zero are returned.
export function checkCounts(summary) {
  if (!signalsWereChecked(summary)) return []
  const rows = [
    {
      key: 'malware-not-checked',
      count: summary.unchecked_count,
      label: (n) => `${plural(n, 'package', 'packages')} not checked for malware`,
      meaning: 'The malware lookup could not be done for these packages, so we cannot say they are free of malware reports.',
    },
    {
      key: 'registry-unavailable',
      count: summary.unavailable_count,
      label: (n) => `Registry unavailable for ${plural(n, 'package', 'packages')}`,
      meaning: 'The npm registry did not answer for these packages. Install-script and package-health checks were not done. The name check still ran.',
    },
    {
      key: 'registry-partial',
      count: summary.partial_count,
      label: (n) => `Registry facts only partly read for ${plural(n, 'package', 'packages')}`,
      meaning: 'The registry gave only some of the facts, so some install-script or package-health checks were skipped for these packages.',
    },
    {
      key: 'skipped-for-time',
      count: summary.skipped_for_time_count,
      label: (n) => `${plural(n, 'package', 'packages')} skipped for time`,
      meaning: 'The scan stops asking the registry after its time limit. These packages were not checked for install scripts or package health.',
    },
  ]
  return rows.filter((row) => row.count > 0).map((row) => ({ key: row.key, count: row.count, text: row.label(row.count), meaning: row.meaning }))
}

// "0 (not fully checked)" instead of a plain 0 for a package whose checks were incomplete.
export function scoreText(pkg) {
  return pkg.incomplete && pkg.score === 0 ? '0 (not fully checked)' : String(pkg.score)
}

// The ONE rule for saying "looking good": the warning-sign checks ran, nothing was left incomplete, and there is no
// malware and no strong sign. Used by the verdict advice and by the "no vulnerabilities" message, so they never disagree.
export function canSayLooksGood(summary, groups) {
  return signalsWereChecked(summary) && (summary.incomplete_packages ?? 0) === 0 && (summary.malware_packages ?? 0) === 0
    && Boolean(groups) && groups.malware.length + groups.attention.length === 0
}

// Strong signs exist (malware or "Needs attention"): the verdict should point at the Alerts section.
export function hasStrongSigns(groups) {
  return Boolean(groups) && groups.malware.length + groups.attention.length > 0
}

// What the vulnerability list says when there are none. "Nice work" only if nothing could hide a problem.
export function noVulnerabilitiesHeading(summary, groups) {
  return canSayLooksGood(summary, groups) ? 'No vulnerabilities found. Nice work.' : 'No known vulnerabilities found.'
}

// Text from a package can hide or reverse itself with invisible and right-to-left control characters. This shows each
// one as a visible escape instead, so what you read is what is there. Example: safe('a\u202Eb') -> 'a\\u202eb'
// oxlint-disable-next-line no-control-regex
const HIDDEN_CHARACTERS = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\u00AD\u061C\u180E\u200B-\u200F\u2028-\u202E\u2060-\u206F\uFEFF]/g
export function safe(text) {
  if (text === null || text === undefined) return ''
  return String(text).replace(HIDDEN_CHARACTERS, (character) => `\\u${character.charCodeAt(0).toString(16).padStart(4, '0')}`)
}
