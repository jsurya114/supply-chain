// format.js: turn raw numbers from the backend into text people can read.

// 0.20608 -> "20.6%". EPSS missing -> "No data".
export function formatEpss(epss) {
  if (epss === null || epss === undefined) return 'No data'
  const percent = epss * 100
  return percent < 0.1 ? '<0.1%' : `${percent.toFixed(1)}%`
}

// 7.2 -> "7.2". When we only had a word like "HIGH", the number is an estimate: "~8.0".
export function formatCvss(score, isEstimated) {
  if (score === null || score === undefined) return 'Not rated'
  return `${isEstimated ? '~' : ''}${score.toFixed(1)}`
}

// "2026-12-06T09:30:00+00:00" -> a date in the user's own language and time zone.
export function formatDate(isoText) {
  if (!isoText) return ''
  return new Date(isoText).toLocaleString()
}

// ["express@4.17.1", "debug@2.6.9"] -> "express@4.17.1 → debug@2.6.9"
export function formatChain(chain) {
  return chain.join(' → ')
}

// The scan's source is either a GitHub link or an uploaded file name.
export function isGithubSource(source) {
  return typeof source === 'string' && source.startsWith('https://')
}

// 1234567 -> "1.2 MB", 340000 -> "332 KB". Used to show the size of the chosen file.
export function formatFileSize(bytes) {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${Math.round(bytes / 1024)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
}

// A short date for chart axes. "2026-12-10T09:30:00+00:00" -> "Dec 10". Unreadable input -> "".
export function shortDate(iso) {
  const date = new Date(iso)
  return Number.isNaN(date.getTime()) ? '' : date.toLocaleDateString(undefined, { month: 'short', day: 'numeric' })
}
