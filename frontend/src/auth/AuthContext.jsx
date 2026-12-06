// AuthContext.jsx: remembers who is signed in, for the whole app.
//
// After a page refresh the in-memory day pass is gone, so on start-up we show the
// membership card (the httpOnly cookie) to /api/auth/refresh to get a new one.
import { useCallback, useEffect, useMemo, useState } from 'react'
import { loginUser, logoutUser, registerUser } from '../api/auth'
import { clearAccessToken, refreshAccessToken, setAccessToken, setSessionExpiredHandler } from '../api/client'
import { AuthContext } from './authContext'

// The start-up refresh must happen EXACTLY ONCE per page load.
// React StrictMode (in development) runs effects twice on purpose. Two refreshes with the same
// membership card would look like a stolen card being reused, and the server would log us out.
// Keeping the promise here, outside React, means every run of the effect shares ONE request.
let startupRefresh = null

function restoreSessionOnce() {
  if (!startupRefresh) {
    startupRefresh = refreshAccessToken()
      .then((result) => result.user)
      .catch(() => null) // no card, or an expired one: simply "not signed in"
  }
  return startupRefresh
}

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null)
  const [isLoading, setIsLoading] = useState(true) // true until we know whether the cookie still works
  const [sessionMessage, setSessionMessage] = useState('')

  // When the backend rejects even the membership card, sign out and explain why on the login page.
  useEffect(() => {
    setSessionExpiredHandler(() => {
      clearAccessToken()
      setUser(null)
      setSessionMessage('Your session has expired. Please sign in again.')
    })
  }, [])

  // Restore the session after a page refresh (one shared request, see above).
  useEffect(() => {
    let isStillMounted = true
    restoreSessionOnce().then((restoredUser) => {
      if (!isStillMounted) return
      setUser(restoredUser)
      setIsLoading(false)
    })
    return () => {
      isStillMounted = false
    }
  }, [])

  const login = useCallback(async (email, password) => {
    const result = await loginUser({ email, password })
    setAccessToken(result.access_token) // memory only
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

  // A real logout: the server cancels the membership card, then we forget the day pass.
  // Even if the server cannot be reached we still sign out locally.
  const logout = useCallback(async () => {
    try {
      await logoutUser()
    } catch {
      // ignore: the local sign-out below still happens
    }
    clearAccessToken()
    setUser(null)
  }, [])

  const value = useMemo(
    () => ({ user, isLoading, sessionMessage, login, register, logout }),
    [user, isLoading, sessionMessage, login, register, logout],
  )
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}
