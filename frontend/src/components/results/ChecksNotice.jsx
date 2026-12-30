// ChecksNotice.jsx: tells the reader which checks could not be completed, in plain words, with counts.
// Shown only when something could not be fully checked. Without it, "nothing found" could be mistaken for "clean".
import { Info } from 'lucide-react'
import { checkCounts } from '../../utils/alerts'
import WhatThisMeans from './WhatThisMeans'

export default function ChecksNotice({ summary }) {
  const rows = checkCounts(summary)
  const incomplete = summary.incomplete_packages ?? 0
  if (rows.length === 0 && incomplete === 0) return null

  return (
    <section className="checks-notice" aria-labelledby="checks-notice-heading">
      <h2 id="checks-notice-heading" className="checks-notice-heading">
        <Info size={20} aria-hidden="true" />
        Not everything could be checked
      </h2>
      <p>
        {incomplete} {incomplete === 1 ? 'package was' : 'packages were'} not fully checked. A package that was not fully checked is
        never shown as clean.
      </p>
      <ul className="checks-notice-list">
        {rows.map((row) => (
          <li key={row.key}>
            <span>{row.text}</span>
            <WhatThisMeans>{row.meaning}</WhatThisMeans>
          </li>
        ))}
      </ul>
    </section>
  )
}
