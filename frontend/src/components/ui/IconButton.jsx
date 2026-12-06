// IconButton.jsx: a button that shows only an icon (like a copy button).
// Screen readers cannot see an icon, so `label` is REQUIRED: it becomes the aria-label
// and the hover tooltip.
export default function IconButton({ icon: Icon, label, className = '', ...rest }) {
  return (
    <button type="button" className={`ui-icon-button ${className}`.trim()} aria-label={label} title={label} {...rest}>
      <Icon size={18} aria-hidden="true" />
    </button>
  )
}
