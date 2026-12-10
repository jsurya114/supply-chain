// Navbar.jsx: the top bar. Logo (links home), page links, the user's name and a Logout button.
// If nobody is signed in (for example on the design preview page) it shows a Sign in button instead.
// On small screens everything except the logo hides behind a menu button (the "hamburger").
import { LogOut, Menu, ScanSearch, User, X } from 'lucide-react'
import { useRef, useState } from 'react'
import { Link, NavLink, useLocation, useNavigate } from 'react-router-dom'
import { useAuth } from '../auth/authContext'
import Button from './ui/Button'
import IconButton from './ui/IconButton'
import Logo from './ui/Logo'

export default function Navbar() {
  const { user, logout } = useAuth()
  const navigate = useNavigate()
  const location = useLocation()
  const [isMenuOpen, setIsMenuOpen] = useState(false)
  const menuButtonRef = useRef(null)

  // Close the menu whenever the user goes somewhere. location.key changes on every navigation.
  // (This is React's way of resetting state when something changes, without an extra effect.)
  const [lastLocationKey, setLastLocationKey] = useState(location.key)
  if (location.key !== lastLocationKey) {
    setLastLocationKey(location.key)
    setIsMenuOpen(false)
  }

  // Escape closes the menu and puts the keyboard back on the button that opened it.
  function handleKeyDown(event) {
    if (event.key === 'Escape' && isMenuOpen) {
      setIsMenuOpen(false)
      menuButtonRef.current.focus()
    }
  }

  async function handleLogout() {
    await logout() // tells the server to cancel the refresh token
    navigate('/login')
  }

  return (
    <header className="ui-navbar" onKeyDown={handleKeyDown}>
      <div className="ui-navbar-inner">
        <Link to="/" className="ui-navbar-brand" aria-label="Home">
          <Logo />
        </Link>

        <IconButton
          ref={menuButtonRef}
          className="ui-navbar-toggle"
          icon={isMenuOpen ? X : Menu}
          label={isMenuOpen ? 'Close menu' : 'Open menu'}
          aria-expanded={isMenuOpen}
          aria-controls="main-menu"
          onClick={() => setIsMenuOpen(!isMenuOpen)}
        />

        <div id="main-menu" className={isMenuOpen ? 'ui-navbar-menu ui-navbar-menu--open' : 'ui-navbar-menu'}>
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
                  <span title={user.name}>{user.name}</span>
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
      </div>
    </header>
  )
}
