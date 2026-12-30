// WhatThisMeans.jsx: a small "What this means" button that opens a short explanation under it.
// A real button (not a hover tooltip), so it works with a keyboard (Enter or Space) and with a finger.
import { CircleHelp } from 'lucide-react'
import { useId, useState } from 'react'

export default function WhatThisMeans({ children }) {
  const [isOpen, setIsOpen] = useState(false)
  const noteId = useId()

  return (
    <span className="what-this-means">
      <button type="button" className="what-this-means-button" aria-expanded={isOpen} aria-controls={isOpen ? noteId : undefined} onClick={() => setIsOpen(!isOpen)}>
        <CircleHelp size={16} aria-hidden="true" />
        What this means
      </button>
      {isOpen && <span id={noteId} className="what-this-means-note small muted">{children}</span>}
    </span>
  )
}
