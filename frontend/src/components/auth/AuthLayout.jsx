// AuthLayout.jsx: the split screen shared by Login and Register.
//   left  = brand panel (logo, network drawing, tagline). Hidden on phones.
//   right = the form, passed in as `children`.
import Logo from '../ui/Logo'
import { PRODUCT_TAGLINE } from '../../utils/brand'
import NetworkIllustration from './NetworkIllustration'

export default function AuthLayout({ title, subtitle, children }) {
  return (
    <div className="auth-layout">
      <aside className="auth-brand">
        <Logo />
        <div className="auth-brand-body">
          <NetworkIllustration />
          <ul className="auth-legend">
            <li><span className="auth-legend-dot auth-legend-dot--ok" aria-hidden="true" />Your packages</li>
            <li><span className="auth-legend-dot auth-legend-dot--bad" aria-hidden="true" />One compromised dependency, and the path it took in</li>
          </ul>
        </div>
        <div>
          <p className="auth-tagline">{PRODUCT_TAGLINE}</p>
          <p className="muted">Scan your npm dependencies and get a clear list of what to fix.</p>
        </div>
      </aside>

      <main className="auth-main">
        <div className="auth-form-area">
          {/* On phones the brand panel is hidden, so the logo moves above the form. */}
          <div className="auth-mobile-logo">
            <Logo />
          </div>
          <h1>{title}</h1>
          <p className="muted auth-subtitle">{subtitle}</p>
          {children}
        </div>
      </main>
    </div>
  )
}
