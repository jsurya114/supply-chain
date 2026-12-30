// trend.js: helpers for the History trend chart. Pure functions, no React, so `npm test` can check them.
//
// Scans are grouped by project NAME only (two different projects with the same name are shown together).
// "Never look clean": a scan from before the warning-sign checks has a score made from vulnerabilities only, and a scan
// with packages that were not fully checked may be too low, so the chart marks both instead of drawing plain points.

// Only finished scans with a number can be plotted. Failed and running scans have no score.
export function isPlottable(scan) {
  return scan.status === 'completed' && typeof scan.project_score === 'number'
}

// Oldest first, newest last. Ties on the date are broken by id (a later scan has a bigger id).
function byTime(a, b) {
  return String(a.created_at).localeCompare(String(b.created_at)) || a.id - b.id
}

// [{ name, scans (oldest first), latest }] with the project of the newest scan first.
export function groupByProject(scans) {
  const groups = new Map()
  for (const scan of scans.filter(isPlottable)) {
    if (!groups.has(scan.project_name)) groups.set(scan.project_name, [])
    groups.get(scan.project_name).push(scan)
  }
  return [...groups.entries()]
    .map(([name, list]) => {
      const sorted = [...list].sort(byTime)
      return { name, scans: sorted, latest: sorted[sorted.length - 1] }
    })
    .sort((a, b) => byTime(b.latest, a.latest))
}

// How a scan's point should be drawn and described.
//   'older'       made before the warning-sign checks existed: score from vulnerabilities only
//   'incomplete'  some packages were not fully checked, so the score may be too low
//   'checked'     all checks ran
export function pointKind(scan) {
  if (scan.signals_checked !== true) return 'older'
  if ((scan.incomplete_packages ?? 0) > 0) return 'incomplete'
  return 'checked'
}

export const KIND_WORDS = {
  older: 'Older scan: vulnerabilities only',
  incomplete: 'Not fully checked',
  checked: 'All checks ran',
}

export function trendPoints(scans) {
  return scans.map((scan, index) => ({
    id: scan.id, index, date: scan.created_at, score: scan.project_score, label: scan.project_label, vulnerable: scan.vulnerable_packages,
    kind: pointKind(scan), malware: scan.malware_packages ?? null, incomplete: scan.incomplete_packages ?? null,
  }))
}

// What to show: 'none' (nothing to plot), 'one' (a single score card, never an empty chart) or 'trend'.
export function chartState(points) {
  if (points.length === 0) return 'none'
  return points.length === 1 ? 'one' : 'trend'
}

// Scans that cannot be plotted (failed or still running), counted over the whole list.
export function leftOutCount(scans) {
  return scans.filter((scan) => !isPlottable(scan)).length
}

// The scan of the same project that finished just before `currentId`, or null. `scans` is the history list.
export function previousScanOf(scans, currentId) {
  const current = scans.find((scan) => scan.id === currentId)
  if (!current) return null
  const earlier = scans.filter((scan) => isPlottable(scan) && scan.project_name === current.project_name && byTime(scan, current) < 0)
  return earlier.length === 0 ? null : earlier.sort(byTime)[earlier.length - 1]
}
