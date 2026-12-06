// validation.js: checks run in the browser before sending a form.
// The backend checks again (never trust the browser), these just give instant feedback.
// Each function returns an error message, or '' when the value is fine.

const EMAIL_PATTERN = /^[^@\s]+@[^@\s]+\.[^@\s]+$/
const GITHUB_URL_PATTERN = /^https:\/\/github\.com\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+?(\.git)?\/?$/
const MAX_UPLOAD_BYTES = 10 * 1024 * 1024
const ALLOWED_FILE_NAMES = ['package.json', 'package-lock.json']

export function checkName(name) {
  if (!name.trim()) return 'Please enter your name.'
  if (name.trim().length > 100) return 'Name must be at most 100 characters.'
  return ''
}

export function checkEmail(email) {
  return EMAIL_PATTERN.test(email.trim()) ? '' : 'Please enter a valid email address.'
}

export function checkNewPassword(password) {
  if (password.length < 8) return 'Password must be at least 8 characters.'
  if (new TextEncoder().encode(password).length > 72) return 'Password is too long (72 bytes at most).'
  return ''
}

export function checkGithubUrl(url) {
  return GITHUB_URL_PATTERN.test(url.trim())
    ? ''
    : 'Please enter a link like https://github.com/owner/repository.'
}

export function checkDependencyFile(file) {
  if (!file) return 'Please choose a file to upload.'
  if (!ALLOWED_FILE_NAMES.includes(file.name)) return 'The file must be named package.json or package-lock.json.'
  if (file.size === 0) return 'This file is empty.'
  if (file.size > MAX_UPLOAD_BYTES) return 'This file is too large (10 MB at most).'
  return ''
}
