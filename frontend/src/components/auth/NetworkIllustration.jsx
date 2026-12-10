// NetworkIllustration.jsx: a flat drawing of a dependency network for the sign-in brand panel.
// Dots are packages, lines are "depends on". The top dot is your app. One dependency deep in the
// tree is compromised (red, with a slow pulse), and the line of packages that lead to it is
// red too: that is how one bad package reaches your app. Purely decorative, so screen readers skip it.

// Every dot: where it sits (x, y) and how big it is (r).
const NODES = {
  app: { x: 200, y: 36, r: 11 },
  a: { x: 90, y: 112, r: 7 },
  b: { x: 200, y: 120, r: 7 },
  c: { x: 312, y: 112, r: 7 },
  a1: { x: 48, y: 200, r: 6 },
  a2: { x: 132, y: 204, r: 6 },
  b1: { x: 176, y: 208, r: 6 },
  b2: { x: 244, y: 206, r: 6 },
  c1: { x: 292, y: 204, r: 6 },
  c2: { x: 360, y: 198, r: 6 },
  a2x: { x: 108, y: 290, r: 5 },
  b1x: { x: 160, y: 292, r: 7 }, // the compromised one
  b2x: { x: 262, y: 290, r: 5 },
  c1x: { x: 322, y: 288, r: 5 },
}

// Every line, as [from, to].
const LINKS = [
  ['app', 'a'], ['app', 'b'], ['app', 'c'],
  ['a', 'a1'], ['a', 'a2'], ['b', 'b1'], ['b', 'b2'], ['c', 'c1'], ['c', 'c2'],
  ['a2', 'a2x'], ['b1', 'b1x'], ['b2', 'b2x'], ['c1', 'c1x'],
]

const COMPROMISED = 'b1x'
// The route the bad package took into the app.
const RISKY_PATH = ['app', 'b', 'b1', 'b1x']

function isOnRiskyPath(from, to) {
  return RISKY_PATH.includes(from) && RISKY_PATH.includes(to)
}

export default function NetworkIllustration() {
  return (
    <svg className="auth-network" viewBox="0 0 400 330" aria-hidden="true" focusable="false">
      {LINKS.map(([from, to]) => (
        <line
          key={`${from}-${to}`}
          x1={NODES[from].x}
          y1={NODES[from].y}
          x2={NODES[to].x}
          y2={NODES[to].y}
          className={isOnRiskyPath(from, to) ? 'auth-link auth-link--risky' : 'auth-link'}
        />
      ))}

      {Object.entries(NODES).map(([id, node]) => (
        <circle
          key={id}
          cx={node.x}
          cy={node.y}
          r={node.r}
          className={id === COMPROMISED ? 'auth-node auth-node--compromised' : 'auth-node'}
        />
      ))}

      {/* the slow pulse ring around the compromised package */}
      <circle cx={NODES[COMPROMISED].x} cy={NODES[COMPROMISED].y} r={NODES[COMPROMISED].r} className="auth-pulse" />
    </svg>
  )
}
