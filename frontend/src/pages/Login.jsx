// Login.jsx: the sign-in page (split layout: brand panel + form).
import { useState } from 'react'
import { Link, Navigate, useLocation } from 'react-router-dom'
import { useAuth } from '../auth/authContext'
import AuthLayout from '../components/auth/AuthLayout'
import Alert from '../components/ui/Alert'
import Button from '../components/ui/Button'
import Input from '../components/ui/Input'
import PasswordInput from '../components/ui/PasswordInput'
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

  // Typing in a field clears that field's error, so the message never lingers after it is fixed.
  function clearError(field) {
    setErrors((current) => ({ ...current, [field]: '' }))
  }

  async function handleSubmit(event) {
    event.preventDefault()
    const newErrors = { email: checkEmail(email), password: password ? '' : 'Please enter your password.' }
    setErrors(newErrors)
    setFormError('')

    // Send the keyboard to the first field that needs attention.
    const firstProblem = ['email', 'password'].find((field) => newErrors[field])
    if (firstProblem) {
      document.getElementById(firstProblem)?.focus()
      return
    }

    setIsSubmitting(true)
    try {
      await login(email.trim(), password)
    } catch (error) {
      setFormError(error.message)
      setIsSubmitting(false)
    }
  }

  return (
    <AuthLayout title="Welcome back" subtitle="Sign in to scan your projects.">
      <form className="auth-form" onSubmit={handleSubmit} noValidate>
        {sessionMessage && <Alert tone="notice">{sessionMessage}</Alert>}
        {formError && <Alert tone="error">{formError}</Alert>}

        <Input
          id="email"
          label="Email"
          type="email"
          autoComplete="email"
          placeholder="you@example.com"
          value={email}
          error={errors.email}
          onChange={(event) => { setEmail(event.target.value); clearError('email') }}
        />
        <PasswordInput
          id="password"
          label="Password"
          autoComplete="current-password"
          value={password}
          error={errors.password}
          onChange={(event) => { setPassword(event.target.value); clearError('password') }}
        />

        <Button type="submit" isLoading={isSubmitting} className="auth-submit">
          {isSubmitting ? 'Signing in…' : 'Sign in'}
        </Button>
      </form>

      <p className="auth-switch muted">
        New here? <Link to="/register">Create an account</Link>
      </p>
    </AuthLayout>
  )
}
