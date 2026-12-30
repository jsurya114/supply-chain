// client.js: the one place that talks to the backend.
//
// Gym analogy:
//  - the ACCESS token is a 15-minute DAY PASS. We keep it only in memory (a variable),
//    so it is gone when the tab closes and is never written to disk.
//  - the REFRESH token is the MEMBERSHIP CARD. It lives in an httpOnly cookie that this
//    code cannot even read; the browser attaches it to /api/auth/... requests by itself.
//  - when the day pass expires (the server answers 401) we silently show the card at the
//    desk (POST /api/auth/refresh), get a new pass, and retry the request.

export class ApiError extends Error {
  constructor(message, status) {
    super(message)
    this.status = status
  }
}

// ---- the day pass (access token), kept in memory only ----
let accessToken = null

export function setAccessToken(token) {
  accessToken = token
}

export function clearAccessToken() {
  accessToken = null
}

// Earlier versions kept the token in localStorage (readable by any script on the page).
// Remove that leftover once, so nothing sensitive stays behind.
localStorage.removeItem('supply_chain_token')

// AuthContext registers a function here that signs the user out when even the
// membership card no longer works (it expired, or the user logged out elsewhere).
let onSessionExpired = () => {}
export function setSessionExpiredHandler(handler) {
  onSessionExpired = handler
}

// The backend sends {"detail": "message"}. For form-shape problems (422) it sends a list instead.
function readErrorMessage(body) {
  if (body && typeof body.detail === 'string') return body.detail
  return 'Something is wrong with the information you entered.'
}

/**
 * Send ONE request and return the parsed JSON. No refreshing and no retrying here.
 * credentials: 'include' makes the browser send and store the httpOnly cookie.
 */
async function sendRequest(path, { method = 'GET', json, formData, token, asFile = false } = {}) {
  const headers = {}
  if (token) headers.Authorization = `Bearer ${token}`
  if (json !== undefined) headers['Content-Type'] = 'application/json'

  let response
  try {
    response = await fetch(path, {
      method,
      headers,
      credentials: 'include',
      body: json !== undefined ? JSON.stringify(json) : formData,
    })
  } catch {
    throw new ApiError('Cannot reach the server. Please check that the backend is running.', 0)
  }

  if (asFile && response.ok) {
    // A downloaded file (the PDF report): the bytes and the name the server suggests.
    return { blob: await response.blob(), contentDisposition: response.headers.get('Content-Disposition') }
  }

  let body = null
  try {
    body = await response.json()
  } catch {
    // not JSON; handled below
  }

  if (!response.ok) throw new ApiError(readErrorMessage(body), response.status)
  return body
}

// ---- swapping the membership card for a new day pass ----

// Every tab of this site shares one cookie, so tabs must take turns. A browser "lock" is like a single
// turnstile: the second tab waits until the first has its new card, then uses that one.
// Very old browsers (and plain http on a network address) have no locks; the server's few seconds
// of grace covers those.
function oneTabAtATime(task) {
  if (!navigator.locks) return task()
  return navigator.locks.request('supply-chain-refresh', task)
}

// Inside one tab: if a refresh is already under way, everyone WAITS FOR THAT SAME ONE instead of starting another.
// This matters: every refresh cancels the old card, so two refreshes with the same card would
// look like a stolen card being reused and the server would log the user out.
// (Typical causes: React StrictMode running an effect twice, or two requests failing at the same moment.)
let refreshInProgress = null

/**
 * Show the membership card (the cookie) and get a new day pass.
 * Returns { access_token, user, ... } and stores the new day pass in memory.
 */
export function refreshAccessToken() {
  if (!refreshInProgress) {
    refreshInProgress = oneTabAtATime(() => sendRequest('/api/auth/refresh', { method: 'POST' }))
      .then((result) => {
        accessToken = result.access_token
        return result
      })
      .finally(() => {
        refreshInProgress = null
      })
  }
  return refreshInProgress
}

/**
 * Send a request to the backend and return the parsed JSON.
 * Example: await apiRequest('/api/scan/3')
 * options: { method, json, formData, signedIn }  (signedIn=false means "no day pass needed", e.g. login)
 *
 * If the day pass has expired (401), we refresh it once and retry the request once.
 */
export async function apiRequest(path, { signedIn = true, ...options } = {}) {
  try {
    return await sendRequest(path, { ...options, token: signedIn ? accessToken : null })
  } catch (error) {
    if (error.status !== 401 || !signedIn) throw error

    try {
      await refreshAccessToken()
    } catch {
      onSessionExpired() // the membership card is no good either: back to the login page
      throw error
    }
    return sendRequest(path, { ...options, token: accessToken })
  }
}
