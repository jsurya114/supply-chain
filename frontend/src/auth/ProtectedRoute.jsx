// ProtectedRoute.jsx: the bouncer. Pages inside it need a signed-in user;
// everyone else is sent to the Login page (and brought back afterwards).
import { Navigate, useLocation } from 'react-router-dom'
import { useAuth } from './authContext'

export default function ProtectedRoute({ children }) {
  const { user, isLoading } = useAuth()
  const location = useLocation()

  if (isLoading) return <p className="page-message">Loading…</p>
  if (!user) return <Navigate to="/login" replace state={{ from: location.pathname }} />
  return children
}
