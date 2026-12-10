// Input.jsx: a labelled text field with an optional hint and error message.
// The label is always visible (not just a placeholder), and the hint/error are linked
// to the input with aria-describedby so screen readers read them out.
import { CircleAlert } from 'lucide-react'

export default function Input({ id, label, hint, error, trailing, className = '', ...inputProps }) {
  const hintId = hint ? `${id}-hint` : undefined
  const errorId = error ? `${id}-error` : undefined
  const describedBy = [hintId, errorId].filter(Boolean).join(' ') || undefined

  return (
    <div className="ui-field">
      <label htmlFor={id} className="ui-label">
        {label}
      </label>
      {/* `trailing` is something that sits inside the right end of the field (like an eye button). */}
      <div className="ui-input-wrap">
        <input
          id={id}
          className={`ui-input ${trailing ? 'ui-input--with-trailing' : ''} ${className}`.trim()}
          aria-invalid={Boolean(error)}
          aria-describedby={describedBy}
          {...inputProps}
        />
        {trailing && <span className="ui-input-trailing">{trailing}</span>}
      </div>
      {hint && (
        <p id={hintId} className="ui-field-hint">
          {hint}
        </p>
      )}
      {error && (
        <p id={errorId} className="ui-field-error" role="alert">
          <CircleAlert size={16} aria-hidden="true" />
          {error}
        </p>
      )}
    </div>
  )
}
