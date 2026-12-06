// client.js: the one place that talks to the backend.
// It adds the sign-in token to every request and turns every failure into a
// friendly ApiError, so pages only have to show error.message.

const TOKEN_KEY = 'supply_chain_token'

export class ApiError extends Error {
  constructor(message, status) {
    super(message)
    this.status = status
  }
}

export function getToken() {
  return localStorage.getItem(TOKEN_KEY)
}

export function saveToken(token) {
  localStorage.setItem(TOKEN_KEY, token)
}

export function clearToken() {
  localStorage.removeItem(TOKEN_KEY)
}

// AuthContext registers a function here that signs the user out when the
// backend says the token is no longer valid (for example it expired).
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
 * Send a request to the backend and return the parsed JSON.
 * Example: await apiRequest('/api/scan/3')
 * options: { method, json, formData, signedIn }  (signedIn=false skips the token, e.g. for login)
 */
export async function apiRequest(path, { method = 'GET', json, formData, signedIn = true } = {}) {
  const headers = {}
  const token = getToken()
  if (signedIn && token) headers.Authorization = `Bearer ${token}`
  if (json !== undefined) headers['Content-Type'] = 'application/json'

  let response
  try {
    response = await fetch(path, {
      method,
      headers,
      body: json !== undefined ? JSON.stringify(json) : formData,
    })
  } catch {
    throw new ApiError('Cannot reach the server. Please check that the backend is running.', 0)
  }

  let body = null
  try {
    body = await response.json()
  } catch {
    // not JSON; handled below
  }

  if (!response.ok) {
    // A 401 on a signed-in request means the token is bad or expired: sign out.
    if (response.status === 401 && signedIn && token) onSessionExpired()
    throw new ApiError(readErrorMessage(body), response.status)
  }
  return body
}
