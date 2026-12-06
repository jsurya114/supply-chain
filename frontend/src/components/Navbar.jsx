// Navbar.jsx: the top bar. Logo (links home), page links, the user's name and a Logout button.
// If nobody is signed in (for example on the design preview page) it shows a Sign in button instead.
import { LogOut, ScanSearch, User } from 'lucide-react'
import { Link, NavLink, useNavigate } from 'react-router-dom'
import { useAuth } from '../auth/authContext'
import Button from './ui/Button'
import Logo from './ui/Logo'

export default function Navbar() {
  const { user, logout } = useAuth()
  const navigate = useNavigate()

  async function handleLogout() {
    await logout() // tells the server to cancel the refresh token
    navigate('/login')
  }

  return (
    <header className="ui-navbar">
      <div className="ui-navbar-inner">
        <Link to="/" className="ui-navbar-brand" aria-label="Home">
          <Logo />
        </Link>

        <nav className="ui-navbar-links" aria-label="Main">
          <NavLink to="/" end className="ui-navbar-link">
            <ScanSearch size={18} aria-hidden="true" />
            New scan
          </NavLink>
        </nav>

        <div className="ui-navbar-user">
          {user ? (
            <>
              <span className="ui-navbar-name">
                <User size={18} aria-hidden="true" />
                <span>{user.name}</span>
              </span>
              <Button variant="secondary" icon={LogOut} onClick={handleLogout}>
                Log out
              </Button>
            </>
          ) : (
            <Button variant="secondary" to="/login">
              Sign in
            </Button>
          )}
        </div>
      </div>
    </header>
  )
}
