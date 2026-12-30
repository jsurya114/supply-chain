// RouteSection.jsx: "Shortest route to each package". Only the routes from your project to packages with a known
// vulnerability, a malware report or a warning sign are drawn, never the whole tree, so it cannot become a hairball.
// Two views of the same routes: a nested text outline (always) and a picture (768px and wider).
import { ChevronDown } from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import { canSayLooksGood, checksSentence, safe, signalsWereChecked } from '../../utils/alerts'
import { buildPathTree, FIRST_SHOWN, routeTo } from '../../utils/pathGraph'
import Button from '../ui/Button'
import Card from '../ui/Card'
import RouteGraph from './RouteGraph'
import RouteOutline from './RouteOutline'

export default function RouteSection({ summary, groups, packages }) {
  const [limit, setLimit] = useState(FIRST_SHOWN)
  const [selectedId, setSelectedId] = useState(null)
  const tree = useMemo(() => buildPathTree(packages, limit), [packages, limit])
  const sectionRef = useRef(null)
  const knownIds = useRef(null) // the rows that existed before "Show more", so the keyboard can go to the first new one

  const route = selectedId === null ? [] : routeTo(tree, selectedId)
  const routeIds = new Set(route.map((node) => node.id))

  useEffect(() => {
    if (knownIds.current === null) return
    const fresh = [...sectionRef.current.querySelectorAll('.route-row')].find((row) => !knownIds.current.has(row.dataset.nodeId))
    fresh?.focus()
    knownIds.current = null
  }, [limit])

  function showMore() {
    knownIds.current = new Set(tree.nodes.map((node) => node.id))
    setLimit(limit + FIRST_SHOWN)
  }

  const nothingToDraw = tree.nodes.length === 1
  const sentence = checksSentence(summary, groups)
  const routeText = route.map((node) => `${safe(node.name)}${node.isRoot ? '' : `@${safe(node.version)}`}`).join(' → ')

  return (
    <Card title="Shortest route to each package">
      <section ref={sectionRef} className="route-section" aria-label="Routes">
        <p className="section-intro muted">Only the shortest route to each package is stored, so a package that can be reached in several ways is shown once, by its shortest route.</p>

        {nothingToDraw ? (
          <p>
            {canSayLooksGood(summary, groups)
              ? 'No package has a known vulnerability, malware report or warning sign, so there is nothing to draw.'
              : `Nothing to draw: no package with a known vulnerability, malware report or warning sign was found. ${sentence}`}
          </p>
        ) : (
          <>
            {!signalsWereChecked(summary) && (
              <p className="small muted">Warning-sign checks were not run for this older scan, so only packages with known vulnerabilities are drawn.</p>
            )}
            <p className="small muted">
              How to read it: a <strong>Direct</strong> package (one your project asks for) is a rectangle with square corners. A <strong>Nested</strong> package
              (needed by another package) is a rounded pill with its depth. A package that only <strong>passes through</strong> is not risky itself.
              Select a package to highlight its route.
            </p>
            <p className="small" role="status">
              {route.length > 0 ? <>Route: <bdi className="mono">{routeText}</bdi></> : 'No package selected.'}
            </p>

            <div className="route-layout">
              <RouteOutline tree={tree} selectedId={selectedId} routeIds={routeIds} onSelect={setSelectedId} />
              <div className="route-graph-box">
                <RouteGraph tree={tree} selectedId={selectedId} routeIds={routeIds} onSelect={setSelectedId} />
              </div>
            </div>

            <div className="route-more">
              <p className="muted" role="status">Showing routes to {tree.shownCount} of {tree.totalRisky} risky packages, worst first.</p>
              {tree.hasMore && (
                <Button variant="secondary" icon={ChevronDown} onClick={showMore}>
                  Show {Math.min(FIRST_SHOWN, tree.totalRisky - tree.shownCount)} more
                </Button>
              )}
            </div>
          </>
        )}
      </section>
    </Card>
  )
}
