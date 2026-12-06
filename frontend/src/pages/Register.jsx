// Register.jsx: create an account, then sign in automatically.
import { useState } from 'react'
import { Link, Navigate, useNavigate } from 'react-router-dom'
import FormField from '../components/FormField'
import { useAuth } from '../auth/authContext'
import { checkEmail, checkName, checkNewPassword } from '../utils/validation'

export default function Register() {
  const { user, register } = useAuth()
  const navigate = useNavigate()
  const [name, setName] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [errors, setErrors] = useState({})
  const [formError, setFormError] = useState('')
  const [isSubmitting, setIsSubmitting] = useState(false)

  if (user) return <Navigate to="/" replace />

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
    if (Object.values(newErrors).some(Boolean)) return

    setIsSubmitting(true)
    try {
      await register(name.trim(), email.trim(), password)
      navigate('/', { replace: true })
    } catch (error) {
      setFormError(error.message)
    } finally {
      setIsSubmitting(false)
    }
  }

  return (
    <main className="auth-page">
      <form className="card auth-card" onSubmit={handleSubmit} noValidate>
        <h1>Create an account</h1>
        {formError && <p className="form-error" role="alert">{formError}</p>}
        <FormField id="name" label="Name" type="text" autoComplete="name" value={name}
          onChange={(event) => setName(event.target.value)} error={errors.name} />
        <FormField id="email" label="Email" type="email" autoComplete="email" value={email}
          onChange={(event) => setEmail(event.target.value)} error={errors.email} />
        <FormField id="password" label="Password (at least 8 characters)" type="password" autoComplete="new-password" value={password}
          onChange={(event) => setPassword(event.target.value)} error={errors.password} />
        <FormField id="confirmPassword" label="Confirm password" type="password" autoComplete="new-password" value={confirmPassword}
          onChange={(event) => setConfirmPassword(event.target.value)} error={errors.confirmPassword} />
        <button type="submit" className="button" disabled={isSubmitting}>
          {isSubmitting ? 'Creating account…' : 'Create account'}
        </button>
        <p className="auth-switch">Already registered? <Link to="/login">Sign in</Link></p>
      </form>
    </main>
  )
}
