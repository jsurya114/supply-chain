// scans.js: start a scan, read its result, and manage your scan history.
import { safeReportFileName } from '../utils/reportFile'
import { apiRequest } from './client'

// Upload package.json or package-lock.json. Returns { scan_id, status }.
export function startFileScan(file) {
  const formData = new FormData()
  formData.append('file', file)
  return apiRequest('/api/scan', { method: 'POST', formData })
}

// Scan a public GitHub repository. Returns { scan_id, status }.
export function startGithubScan(url) {
  return apiRequest('/api/scan/github', { method: 'POST', json: { url } })
}

// Status while running, full result when status === 'completed'.
export function fetchScan(scanId) {
  return apiRequest(`/api/scan/${scanId}`)
}

const HISTORY_PAGE_SIZE = 20

// One page of your past scans, newest first, skipping the first `offset`. Returns { scans, total }.
export function fetchScanHistory(offset = 0) {
  return apiRequest(`/api/scans?limit=${HISTORY_PAGE_SIZE}&offset=${offset}`)
}

// Delete one of your scans for good.
export function deleteScan(scanId) {
  return apiRequest(`/api/scan/${scanId}`, { method: 'DELETE' })
}

// Up to 100 of your latest scans (the most the server gives at once), for the trend chart. Returns { scans, total }.
export function fetchScansForTrend() {
  return apiRequest('/api/scans?limit=100&offset=0')
}

// The finished scan as a PDF. Returns { blob, fileName }. Throws an ApiError with a plain message if the server refuses.
export async function downloadScanReport(scanId) {
  const { blob, contentDisposition } = await apiRequest(`/api/scan/${scanId}/report.pdf`, { asFile: true })
  return { blob, fileName: safeReportFileName(contentDisposition, scanId) }
}
