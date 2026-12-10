// Register.jsx: create an account, then sign in automatically (split layout: brand panel + form).
import { useState } from 'react'
import { Link, Navigate } from 'react-router-dom'
import { useAuth } from '../auth/authContext'
import AuthLayout from '../components/auth/AuthLayout'
import Alert from '../components/ui/Alert'
import Button from '../components/ui/Button'
import Input from '../components/ui/Input'
import PasswordInput from '../components/ui/PasswordInput'
import { checkEmail, checkName, checkNewPassword } from '../utils/validation'

// The order the fields appear in, used to focus the first one with a problem.
const FIELD_ORDER = ['name', 'email', 'password', 'confirmPassword']

export default function Register() {
  const { user, register } = useAuth()
  const [name, setName] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [errors, setErrors] = useState({})
  const [formError, setFormError] = useState('')
  const [isSubmitting, setIsSubmitting] = useState(false)

  // After registering we are signed in automatically, so just move on to the home page.
  if (user) return <Navigate to="/" replace />

  function clearError(field) {
    setErrors((current) => ({ ...current, [field]: '' }))
  }

  async function handleSubmit(event) {
    event.preventDefault()
    const newErrors = {
      name: checkName(name),
      email: checkEmail(email),
      password: checkNewPassword(password),
      confirmPassword: confirmPassword === password ? '' : 'The two passwords do not match.',
    }
    setErrors(newErrors)
    setFormError('')

    const firstProblem = FIELD_ORDER.find((field) => newErrors[field])
    if (firstProblem) {
      document.getElementById(firstProblem)?.focus()
      return
    }

    setIsSubmitting(true)
    try {
      await register(name.trim(), email.trim(), password)
    } catch (error) {
      setFormError(error.message)
      setIsSubmitting(false)
    }
  }

  return (
    <AuthLayout title="Create your account" subtitle="It only takes a minute.">
      <form className="auth-form" onSubmit={handleSubmit} noValidate>
        {formError && <Alert tone="error">{formError}</Alert>}

        <Input
          id="name"
          label="Name"
          autoComplete="name"
          placeholder="Asha"
          value={name}
          error={errors.name}
          onChange={(event) => { setName(event.target.value); clearError('name') }}
        />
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
          hint="At least 8 characters."
          autoComplete="new-password"
          value={password}
          error={errors.password}
          onChange={(event) => { setPassword(event.target.value); clearError('password') }}
        />
        <PasswordInput
          id="confirmPassword"
          label="Confirm password"
          autoComplete="new-password"
          value={confirmPassword}
          error={errors.confirmPassword}
          onChange={(event) => { setConfirmPassword(event.target.value); clearError('confirmPassword') }}
        />

        <Button type="submit" isLoading={isSubmitting} className="auth-submit">
          {isSubmitting ? 'Creating account…' : 'Create account'}
        </Button>
      </form>

      <p className="auth-switch muted">
        Already registered? <Link to="/login">Sign in</Link>
      </p>
    </AuthLayout>
  )
}
