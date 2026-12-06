// useScanPolling.js: asks the backend "how is my scan going?" every 1.5 seconds
// until it has completed or failed. Used by the New Scan page (progress) and the Results page.
import { useEffect, useState } from 'react'
import { fetchScan } from './scans'

const POLL_INTERVAL_MS = 1500
const MAX_CONSECUTIVE_FAILURES = 5 // a brief network blip should not end the scan view

export function useScanPolling(scanId) {
  // We remember WHICH scan the data belongs to, so data from an old scan is never shown for a new one.
  const [latest, setLatest] = useState({ scanId: null, scan: null, errorMessage: '' })

  useEffect(() => {
    if (scanId === null || scanId === undefined) return undefined

    let isCancelled = false
    let timerId
    let failures = 0

    async function checkScan() {
      try {
        const scan = await fetchScan(scanId)
        if (isCancelled) return
        failures = 0
        setLatest({ scanId, scan, errorMessage: '' })
        if (scan.status === 'completed' || scan.status === 'failed') return // stop polling
      } catch (error) {
        if (isCancelled) return
        failures += 1
        if (error.status === 404 || error.status === 401 || failures >= MAX_CONSECUTIVE_FAILURES) {
          setLatest({ scanId, scan: null, errorMessage: error.message })
          return
        }
      }
      timerId = setTimeout(checkScan, POLL_INTERVAL_MS)
    }

    checkScan()

    return () => {
      isCancelled = true
      clearTimeout(timerId)
    }
  }, [scanId])

  const isCurrent = String(latest.scanId) === String(scanId)
  return { scan: isCurrent ? latest.scan : null, errorMessage: isCurrent ? latest.errorMessage : '' }
}
