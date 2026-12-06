// Card.jsx: the standard panel (dark surface, 1px border, rounded corners).
// Give it a `title` (and optionally an `icon`) to get a header; `actions` sits at the right of the header.
export default function Card({ title, icon: Icon, actions, as: Tag = 'section', className = '', children, ...rest }) {
  return (
    <Tag className={`ui-card ${className}`.trim()} {...rest}>
      {(title || actions) && (
        <header className="ui-card-header">
          {Icon && <Icon size={20} className="ui-card-icon" aria-hidden="true" />}
          {title && <h2 className="ui-card-title">{title}</h2>}
          {actions && <div className="ui-card-actions">{actions}</div>}
        </header>
      )}
      {children}
    </Tag>
  )
}
