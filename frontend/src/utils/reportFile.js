// reportFile.js: the file name for a downloaded PDF report. Pure functions, no React, so `npm test` can check them.
//
// The server already sends a safe name (letters, digits and dashes). We still check it here, because the name ends up on
// the user's disk: anything unusual is replaced by "report-<scan id>.pdf".

const SAFE_FILE_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,80}\.pdf$/

export function safeReportFileName(contentDisposition, scanId) {
  const match = /filename="([^"]*)"/.exec(contentDisposition ?? '')
  const name = match ? match[1] : ''
  return SAFE_FILE_NAME.test(name) && !name.includes('..') ? name : `report-${Number(scanId)}.pdf`
}
