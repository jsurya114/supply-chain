// Navbar.jsx: top bar with the app name, a New Scan link, the user's name and Logout.
import { Link, useNavigate } from 'react-router-dom'
import { useAuth } from '../auth/authContext'

export default function Navbar() {
  const { user, logout } = useAuth()
  const navigate = useNavigate()

  async function handleLogout() {
    await logout() // tells the server to cancel the refresh token
    navigate('/login')
  }

  return (
    <header className="navbar">
      <Link to="/" className="navbar-brand">
        Supply Chain Analysis
      </Link>
      <nav className="navbar-links" aria-label="Main">
        <Link to="/">New scan</Link>
      </nav>
      <div className="navbar-user">
        <span>{user.name}</span>
        <button type="button" className="button button-secondary" onClick={handleLogout}>
          Log out
        </button>
      </div>
    </header>
  )
}
