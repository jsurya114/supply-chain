// SeverityBadge.jsx: a coloured word (Critical / High / Medium / Low).
// Always shows the WORD, not only a colour, so colour-blind users are not left out.
export default function SeverityBadge({ label }) {
  return <span className={`badge badge-${label.toLowerCase()}`}>{label}</span>
}
