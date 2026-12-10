// DependencyPath.jsx: how a package got into the project, as a chain:
//   your project  >  express@4.17.1  >  debug@2.6.9
import { ChevronRight } from 'lucide-react'

export default function DependencyPath({ chain }) {
  const steps = ['your project', ...chain]

  return (
    <ol className="path" aria-label="How it got in">
      {steps.map((step, index) => (
        <li key={`${index}-${step}`} className="path-step">
          {index > 0 && <ChevronRight size={14} aria-hidden="true" />}
          <span className={index === steps.length - 1 ? 'path-name path-name--last mono' : 'path-name mono'}>{step}</span>
        </li>
      ))}
    </ol>
  )
}
