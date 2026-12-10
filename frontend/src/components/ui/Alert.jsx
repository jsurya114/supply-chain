// Alert.jsx: a short message box above a form or page.
//   tone="error"   something went wrong (red icon and border)
//   tone="notice"  good to know (amber icon and border)
// The text stays in the normal light colour (not red or amber) so it is easy to read;
// only the icon and the border carry the colour.
import { CircleAlert, Info } from 'lucide-react'

export default function Alert({ tone = 'error', children }) {
  const Icon = tone === 'error' ? CircleAlert : Info
  // role="alert" makes screen readers announce errors straight away; notices are announced politely.
  return (
    <div className={`ui-alert ui-alert--${tone}`} role={tone === 'error' ? 'alert' : 'status'}>
      <Icon size={20} aria-hidden="true" />
      <p>{children}</p>
    </div>
  )
}
