// auth.js: register, sign in, sign out, and "who am I" calls.
import { apiRequest } from './client'

export function registerUser({ name, email, password }) {
  return apiRequest('/api/auth/register', { method: 'POST', json: { name, email, password }, signedIn: false })
}

// Returns { access_token, user, expires_in }. The server also sets the httpOnly refresh cookie.
export function loginUser({ email, password }) {
  return apiRequest('/api/auth/login', { method: 'POST', json: { email, password }, signedIn: false })
}

// Tells the server to cancel the refresh token and clear the cookie (a REAL logout).
export function logoutUser() {
  return apiRequest('/api/auth/logout', { method: 'POST', signedIn: false })
}

export function fetchCurrentUser() {
  return apiRequest('/api/auth/me')
}
