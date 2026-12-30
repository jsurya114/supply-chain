// RouteOutline.jsx: the routes as a nested list. This is the phone view, and the keyboard and screen-reader view on
// every size. Each row is a real button: Enter or Space highlights that package's route (also in the picture).
// Everything is plain text (package names come from outside); hidden and right-to-left characters are made visible.
import { RectangleHorizontal, Square } from 'lucide-react'
import { safe } from '../../utils/alerts'
import Badge from '../ui/Badge'

function Row({ node, selectedId, routeIds, onSelect }) {
  const isSelected = node.id === selectedId
  const isOnRoute = routeIds.has(node.id) && !isSelected
  const Shape = node.isDirect ? Square : RectangleHorizontal
  const label = `${safe(node.name)}@${safe(node.version)}`

  return (
    <li className={`route-item${isOnRoute ? ' route-item--on-route' : ''}`}>
      <button type="button" className="route-row" aria-pressed={isSelected} data-node-id={node.id} onClick={() => onSelect(node.id)}>
        <Shape size={18} aria-hidden="true" className={node.isDirect ? 'route-shape route-shape--direct' : 'route-shape route-shape--nested'} />
        <span className="route-row-text">
          <bdi className="mono route-name">{label}</bdi>
          <span className="route-tags">
            <Badge>{node.isDirect ? 'Direct' : `Nested, depth ${node.depth}`}</Badge>
            {/* A package on the way shows its own warnings too. "Passes through" is said only when it has none. */}
            {node.states.length > 0 ? node.states.map((state) => <Badge key={state}>{state}</Badge>) : <Badge>Passes through</Badge>}
            {node.versionCount > 1 && <Badge>{node.versionCount} versions in this picture</Badge>}
          </span>
          {node.routeTooLong && <span className="small muted">The route is too long to draw, so it is shown straight under your project.</span>}
          {isOnRoute && <span className="visually-hidden">On the selected route</span>}
        </span>
      </button>
      {node.children.length > 0 && (
        <ul className="route-children">
          {node.children.map((child) => <Row key={child.id} node={child} selectedId={selectedId} routeIds={routeIds} onSelect={onSelect} />)}
        </ul>
      )}
    </li>
  )
}

export default function RouteOutline({ tree, selectedId, routeIds, onSelect }) {
  return (
    <ul className="route-outline" aria-label="Routes from your project to each risky package">
      {tree.root.children.map((node) => <Row key={node.id} node={node} selectedId={selectedId} routeIds={routeIds} onSelect={onSelect} />)}
    </ul>
  )
}
