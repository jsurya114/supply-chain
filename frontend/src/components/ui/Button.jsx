// Button.jsx: the one button used everywhere, so every button looks and behaves the same.
//   variant="primary"   the main action (accent colour), one per screen
//   variant="secondary" a quieter action (outlined)
//   variant="ghost"     the quietest (no border)
// Extras: an optional icon, a loading state (spinner, clicks ignored), and `to` to make it a link.
import { LoaderCircle } from 'lucide-react'
import { Link } from 'react-router-dom'

export default function Button({
  variant = 'primary',
  icon: Icon,
  isLoading = false,
  to,
  children,
  className = '',
  ...rest
}) {
  const classes = `ui-button ui-button--${variant} ${className}`.trim()
  const content = (
    <>
      {isLoading ? <LoaderCircle className="ui-spinner" size={18} aria-hidden="true" /> : Icon && <Icon size={18} aria-hidden="true" />}
      <span>{children}</span>
    </>
  )

  // With `to` the button is really a link (it goes to another page) but looks the same.
  if (to) {
    return (
      <Link to={to} className={classes} {...rest}>
        {content}
      </Link>
    )
  }

  return (
    <button type="button" className={classes} disabled={isLoading || rest.disabled} aria-busy={isLoading || undefined} {...rest}>
      {content}
    </button>
  )
}
