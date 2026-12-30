// CompareList.jsx: one group of compared problems (New, Fixed, Unchanged, Could not compare), 10 at a time.
// Text comes from outside (package names, reasons), so it is plain text with hidden characters made visible.
import { ChevronDown } from 'lucide-react'
import { useEffect, useId, useRef, useState } from 'react'
import { safe } from '../../utils/alerts'
import Badge from '../ui/Badge'
import Button from '../ui/Button'

const PAGE_SIZE = 10
const KIND_WORDS = { vulnerability: 'Vulnerability', malware: 'Malware', 'warning sign': 'Warning sign' }

export default function CompareList({ title, icon: Icon, intro, problems }) {
  const [shown, setShown] = useState(PAGE_SIZE)
  const headingId = useId()
  const listRef = useRef(null)
  const itemToFocus = useRef(null) // after "Show more", the keyboard goes to the first new item (the button may be gone)

  useEffect(() => {
    if (itemToFocus.current === null) return
    listRef.current?.children[itemToFocus.current]?.focus()
    itemToFocus.current = null
  }, [shown])

  function showMore() {
    itemToFocus.current = shown
    setShown(shown + PAGE_SIZE)
  }

  if (problems.length === 0) return null
  const visible = problems.slice(0, shown)
  const hidden = problems.length - visible.length

  return (
    <section className="compare-group" aria-labelledby={headingId}>
      <h3 id={headingId} className="compare-group-title"><Icon size={18} aria-hidden="true" />{title} ({problems.length})</h3>
      {intro && <p className="small muted">{intro}</p>}
      <ul className="compare-items" ref={listRef}>
        {visible.map((problem) => (
          <li key={problem.key} className="compare-item" tabIndex={-1}>
            <Badge>{KIND_WORDS[problem.kind]}</Badge>
            <span className="compare-text">{safe(problem.text)}</span>
            {problem.note && <span className="small muted">{safe(problem.note)}</span>}
          </li>
        ))}
      </ul>
      {hidden > 0 && <Button variant="secondary" icon={ChevronDown} onClick={showMore}>Show {Math.min(PAGE_SIZE, hidden)} more</Button>}
    </section>
  )
}
