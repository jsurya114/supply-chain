// Card.jsx: the standard panel (dark surface, 1px border, rounded corners).
// Give it a `title` to get a heading.
export default function Card({ title, as: Tag = 'section', className = '', children, ...rest }) {
  return (
    <Tag className={`ui-card ${className}`.trim()} {...rest}>
      {title && <h2 className="ui-card-title">{title}</h2>}
      {children}
    </Tag>
  )
}
