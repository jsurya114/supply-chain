// authContext.js: the shared "who is signed in" box and the hook to read it.
// Kept apart from AuthProvider so that file only exports a component.
import { createContext, useContext } from 'react'

export const AuthContext = createContext(null)

export function useAuth() {
  return useContext(AuthContext)
}
