// Logo.jsx: a shield with three connected dots inside (a tiny dependency network),
// plus the product name. It is drawn with flat strokes and `currentColor`, so it takes
// the accent colour from CSS and never needs a hardcoded colour.
import { PRODUCT_NAME } from '../../utils/brand'

export default function Logo({ size = 32, showName = true }) {
  return (
    <span className="ui-logo">
      <svg width={size} height={size} viewBox="0 0 32 32" fill="none" aria-hidden="true" className="ui-logo-mark">
        {/* the shield */}
        <path
          d="M16 3 L27 7 V15 C27 22 22 27 16 29 C10 27 5 22 5 15 V7 Z"
          stroke="currentColor"
          strokeWidth="2"
          strokeLinejoin="round"
        />
        {/* the links between the dots */}
        <path d="M16 11 L11 19 M16 11 L21 19 M11 19 L21 19" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
        {/* the three dots (packages) */}
        <circle cx="16" cy="11" r="2.2" fill="currentColor" />
        <circle cx="11" cy="19" r="2.2" fill="currentColor" />
        <circle cx="21" cy="19" r="2.2" fill="currentColor" />
      </svg>
      {showName ? <span className="ui-logo-name">{PRODUCT_NAME}</span> : <span className="visually-hidden">{PRODUCT_NAME}</span>}
    </span>
  )
}
