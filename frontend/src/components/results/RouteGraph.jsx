// RouteGraph.jsx: the routes drawn as a picture (SVG, no library). Shown from 768px up, as an extra.
// It is hidden from screen readers and has no tab stops: the outline next to it holds the same routes as real buttons,
// so keyboard and screen-reader users never meet the same content twice. Clicking a node here selects the same route.
//   Direct package   a rectangle with square corners, solid border, label "Direct"
//   Nested package   a pill (fully rounded), dashed border, label "Nested, depth N"
//   Passes through   thin dotted border (a package on the way that is not risky itself)
// Risk is also in WORDS inside each node, never colour alone. All text is plain text.
import { layoutPathTree, ROOT_LABEL, shorten } from '../../utils/pathGraph'
import { safe } from '../../utils/alerts'
import { levelForLabel } from '../../utils/riskBands'

function secondLine(node) {
  if (node.isRoot) return ''
  const kind = node.isDirect ? 'Direct' : `Nested, depth ${node.depth}`
  const words = node.states.length > 0 ? node.states.slice(0, 2).join(', ') : 'passes through'
  return `${kind} · ${words}`
}

function Node({ node, layout, selectedId, routeIds, onSelect }) {
  const dimmed = selectedId !== null && !routeIds.has(node.id)
  const onRoute = routeIds.has(node.id)
  const level = node.isRisky && node.pkg ? levelForLabel(node.pkg.label) : null
  const classes = [
    'route-node',
    node.isRoot ? 'route-node--root' : node.isDirect ? 'route-node--direct' : 'route-node--nested',
    node.isTarget ? 'route-node--target' : 'route-node--through',
    level ? `route-node--${level}` : '',
    onRoute && selectedId !== null ? 'route-node--on-route' : '',
    dimmed ? 'route-node--dim' : '',
  ].filter(Boolean).join(' ')
  const full = node.isRoot ? ROOT_LABEL : `${safe(node.name)}@${safe(node.version)}`
  const rounded = node.isRoot ? 8 : node.isDirect ? 2 : layout.nodeHeight / 2

  return (
    <g transform={`translate(${node.x} ${node.y})`} className={classes} onClick={() => !node.isRoot && onSelect(node.id)}>
      <title>{`${full}. ${secondLine(node)}`}</title>
      <rect width={layout.nodeWidth} height={layout.nodeHeight} rx={rounded} />
      <text x={node.isRoot ? layout.nodeWidth / 2 : 14} y={node.isRoot ? layout.nodeHeight / 2 + 5 : 22} className="route-node-name" textAnchor={node.isRoot ? 'middle' : 'start'}>
        {shorten(full, node.isRoot ? 30 : 24)}
      </text>
      {!node.isRoot && <text x={14} y={40} className="route-node-note">{shorten(secondLine(node), 30)}</text>}
    </g>
  )
}

export default function RouteGraph({ tree, selectedId, routeIds, onSelect }) {
  const layout = layoutPathTree(tree)

  return (
    // Never smaller than 70% of its natural size, so the words stay readable; a wide picture scrolls inside its box instead.
    <svg className="route-graph" viewBox={`0 0 ${layout.width} ${layout.height}`} style={{ minWidth: Math.round(layout.width * 0.7) }} aria-hidden="true" focusable="false">
      {layout.edges.map((edge) => {
        const middle = (edge.x1 + edge.x2) / 2
        const onRoute = selectedId !== null && routeIds.has(edge.toId)
        return (
          <path
            key={edge.id}
            className={onRoute ? 'route-edge route-edge--on-route' : 'route-edge'}
            d={`M ${edge.x1} ${edge.y1} C ${middle} ${edge.y1}, ${middle} ${edge.y2}, ${edge.x2} ${edge.y2}`}
          />
        )
      })}
      {layout.nodes.map((node) => <Node key={node.id} node={node} layout={layout} selectedId={selectedId} routeIds={routeIds} onSelect={onSelect} />)}
    </svg>
  )
}
