// AuthContext.jsx: remembers who is signed in, for the whole app.
// On page load it uses the saved token to ask the backend "who am I?",
// so a refresh does not sign you out.
import { useCallback, useEffect, useMemo, useState } from 'react'
import { fetchCurrentUser, loginUser, registerUser } from '../api/auth'
import { clearToken, getToken, saveToken, setSessionExpiredHandler } from '../api/client'
import { AuthContext } from './authContext'

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null)
  const [isLoading, setIsLoading] = useState(Boolean(getToken())) // only need to wait if a token exists
  const [sessionMessage, setSessionMessage] = useState('')

  const logout = useCallback(() => {
    clearToken()
    setUser(null)
  }, [])

  // When the backend rejects our token, sign out and explain why on the login page.
  useEffect(() => {
    setSessionExpiredHandler(() => {
      logout()
      setSessionMessage('Your session has expired. Please sign in again.')
    })
  }, [logout])

  // Restore the session after a page refresh.
  useEffect(() => {
    if (!getToken()) return
    fetchCurrentUser()
      .then(setUser)
      .catch(() => clearToken())
      .finally(() => setIsLoading(false))
  }, [])

  const login = useCallback(async (email, password) => {
    const result = await loginUser({ email, password })
    saveToken(result.access_token)
    setSessionMessage('')
    setUser(result.user)
  }, [])

  const register = useCallback(
    async (name, email, password) => {
      await registerUser({ name, email, password })
      await login(email, password) // sign in straight after registering
    },
    [login],
  )

  const value = useMemo(
    () => ({ user, isLoading, sessionMessage, login, register, logout }),
    [user, isLoading, sessionMessage, login, register, logout],
  )
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}
