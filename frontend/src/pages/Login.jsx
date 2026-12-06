// Login.jsx: sign in with email and password.
import { useState } from 'react'
import { Link, Navigate, useLocation } from 'react-router-dom'
import FormField from '../components/FormField'
import { useAuth } from '../auth/authContext'
import { checkEmail } from '../utils/validation'

export default function Login() {
  const { user, login, sessionMessage } = useAuth()
  const location = useLocation()
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [errors, setErrors] = useState({})
  const [formError, setFormError] = useState('')
  const [isSubmitting, setIsSubmitting] = useState(false)

  // Once signed in, go back to the page the user originally wanted (or the home page).
  // This is the only redirect, so there is no race between two redirects.
  if (user) return <Navigate to={location.state?.from || '/'} replace />

  async function handleSubmit(event) {
    event.preventDefault()
    const newErrors = { email: checkEmail(email), password: password ? '' : 'Please enter your password.' }
    setErrors(newErrors)
    setFormError('')
    if (newErrors.email || newErrors.password) return

    setIsSubmitting(true)
    try {
      await login(email.trim(), password)
    } catch (error) {
      setFormError(error.message)
    } finally {
      setIsSubmitting(false)
    }
  }

  return (
    <main className="auth-page">
      <form className="card auth-card" onSubmit={handleSubmit} noValidate>
        <h1>Sign in</h1>
        {sessionMessage && <p className="notice" role="status">{sessionMessage}</p>}
        {formError && <p className="form-error" role="alert">{formError}</p>}
        <FormField id="email" label="Email" type="email" autoComplete="email" value={email}
          onChange={(event) => setEmail(event.target.value)} error={errors.email} />
        <FormField id="password" label="Password" type="password" autoComplete="current-password" value={password}
          onChange={(event) => setPassword(event.target.value)} error={errors.password} />
        <button type="submit" className="button" disabled={isSubmitting}>
          {isSubmitting ? 'Signing in…' : 'Sign in'}
        </button>
        <p className="auth-switch">New here? <Link to="/register">Create an account</Link></p>
      </form>
    </main>
  )
}
