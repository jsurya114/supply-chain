// auth.js: register, sign in, and "who am I" calls.
import { apiRequest } from './client'

export function registerUser({ name, email, password }) {
  return apiRequest('/api/auth/register', { method: 'POST', json: { name, email, password }, signedIn: false })
}

// Returns { access_token, user, expires_in }
export function loginUser({ email, password }) {
  return apiRequest('/api/auth/login', { method: 'POST', json: { email, password }, signedIn: false })
}

export function fetchCurrentUser() {
  return apiRequest('/api/auth/me')
}
