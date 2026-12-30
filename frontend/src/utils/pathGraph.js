// pathGraph.js: turns the scan's "how it got in" chains into one small tree of ROUTES, and lays it out.
// Pure functions, no React, so `npm test` can check them.
//
// Metro-map idea: we draw only the routes from "Your project" to the risky packages (known vulnerability, malware
// report, or a warning sign), with shared stretches drawn once. We never draw the whole dependency tree.
//
// The data: every package has `introduced_via`, the SHORTEST chain of package keys from a direct dependency to it,
// e.g. ["express@4.17.1", "accepts@1.3.7"]. Only that one route per package is stored.
import { alertLevel } from './alerts.js'

export const ROOT_LABEL = 'Your project'
export const FIRST_SHOWN = 10 // risky packages drawn at first; "Show more" adds this many each time
export const MAX_DEPTH = 60 // a longer chain is not drawn as a route (see buildPathTree)

// "@scope/name@1.2.3" -> { name: "@scope/name", version: "1.2.3" }. The version starts after the LAST "@" that is not first.
export function parseKey(key) {
  const text = String(key)
  const at = text.lastIndexOf('@')
  return at > 0 ? { name: text.slice(0, at), version: text.slice(at + 1) } : { name: text, version: '' }
}

// Is this package one of the risky ones that get a route? (Old scans have no flags: only vulnerabilities count there.)
export function isRisky(pkg) {
  return (pkg.vulnerability_count ?? 0) > 0 || Boolean(pkg.malicious) || (pkg.flags ?? []).length > 0
}

// The words shown on a node. Meaning is never carried by colour alone.
export function nodeStates(pkg) {
  const states = []
  if (pkg.malicious) states.push('Malware')
  const level = alertLevel(pkg)
  if (level === 'attention') states.push('Needs attention')
  else if (level === 'worth') states.push('Worth a look')
  else if (level === 'info') states.push('Information')
  if ((pkg.vulnerability_count ?? 0) > 0) states.push(pkg.highest_cvss == null ? 'Vulnerable' : `Vulnerable (CVSS ${pkg.highest_cvss})`)
  if (pkg.incomplete === true) states.push('Not fully checked')
  return states
}

// A text cut for the picture only (the full text stays in the outline and in the node's title). Counts characters, not bytes.
export function shorten(text, max) {
  const letters = Array.from(String(text))
  return letters.length <= max ? letters.join('') : `${letters.slice(0, max - 1).join('')}…`
}

// Build the route tree for the `limit` worst risky packages.
// Returns { root, nodes (root first, depth-first order), totalRisky, shownCount, hasMore }.
export function buildPathTree(packages, limit = FIRST_SHOWN) {
  const byKey = new Map(packages.map((pkg) => [pkg.key, pkg]))
  const risky = packages
    .filter(isRisky)
    .sort((a, b) => (b.score ?? 0) - (a.score ?? 0) || String(a.key).localeCompare(String(b.key)))
  const shown = risky.slice(0, limit)

  const root = { id: '', parentId: null, depth: 0, isRoot: true, name: ROOT_LABEL, version: '', key: null, pkg: null, isTarget: false, isDirect: false, states: [], children: [] }
  const nodes = [root]
  const byId = new Map([['', root]])

  for (const pkg of shown) {
    let chain = Array.isArray(pkg.introduced_via) && pkg.introduced_via.length > 0 ? pkg.introduced_via : [pkg.key]
    if (chain[chain.length - 1] !== pkg.key) chain = [...chain, pkg.key] // the route must end at the package itself
    // A route that is too long to draw puts the package straight under the project, and says so.
    const routeTooLong = chain.length > MAX_DEPTH
    if (routeTooLong) chain = [pkg.key]

    let parent = root
    chain.forEach((key, index) => {
      const id = `${parent.id}>${key}` // the id is the whole path, so the same key reached two ways is two nodes
      let node = byId.get(id)
      if (!node) {
        const known = byKey.get(key)
        const { name, version } = known ? { name: known.name, version: known.version } : parseKey(key)
        node = {
          id, parentId: parent.id, depth: parent.depth + 1, isRoot: false, key, name, version, pkg: known ?? null,
          // Words come from the package's own record, so a risky or unchecked package on the way is never shown as plain
          // "passes through". A key with no record at all is "not fully checked": we know nothing about it.
          isTarget: false, isRisky: known ? isRisky(known) : false, isDirect: parent.isRoot,
          states: known ? nodeStates(known) : ['Not fully checked'], children: [], routeTooLong: false,
        }
        parent.children.push(node)
        byId.set(id, node)
        nodes.push(node)
      }
      if (index === chain.length - 1) { // the end of the chain is the risky package itself
        node.isTarget = true // drawn as a stop of its own (one of the worst N)
        node.routeTooLong = routeTooLong
      }
      parent = node
    })
  }

  // Several versions of one package in the picture: tell each of them how many there are.
  const versionsByName = new Map()
  for (const node of nodes) {
    if (node.isRoot) continue
    if (!versionsByName.has(node.name)) versionsByName.set(node.name, new Set())
    versionsByName.get(node.name).add(node.version)
  }
  for (const node of nodes) node.versionCount = node.isRoot ? 1 : versionsByName.get(node.name).size

  return { root, nodes, totalRisky: risky.length, shownCount: shown.length, hasMore: shown.length < risky.length }
}

// The nodes from the project down to one node, e.g. [root, express, accepts]. Unknown id -> [].
export function routeTo(tree, id) {
  const byId = new Map(tree.nodes.map((node) => [node.id, node]))
  const route = []
  for (let node = byId.get(id); node; node = byId.get(node.parentId)) route.unshift(node)
  return route[0]?.isRoot ? route : []
}

// Where each node goes, left to right: depth is the column, each leaf gets its own row, a parent sits at the middle
// of its children. Iterative (no recursion), so a very deep chain cannot overflow the stack.
export function layoutPathTree(tree, { columnWidth = 250, rowHeight = 68, nodeWidth = 210, nodeHeight = 52, margin = 8 } = {}) {
  const position = new Map()
  let nextRow = 0
  const stack = [{ node: tree.root, visited: false }]
  while (stack.length > 0) {
    const frame = stack.pop()
    const { node } = frame
    if (!frame.visited) {
      stack.push({ node, visited: true })
      for (let index = node.children.length - 1; index >= 0; index--) stack.push({ node: node.children[index], visited: false })
    } else if (node.children.length === 0) {
      position.set(node.id, nextRow++)
    } else {
      const rows = node.children.map((child) => position.get(child.id))
      position.set(node.id, (rows[0] + rows[rows.length - 1]) / 2)
    }
  }

  const placed = tree.nodes.map((node) => ({ ...node, x: margin + node.depth * columnWidth, y: margin + position.get(node.id) * rowHeight }))
  const at = new Map(placed.map((node) => [node.id, node]))
  const edges = placed.filter((node) => !node.isRoot).map((node) => {
    const from = at.get(node.parentId)
    return { id: node.id, fromId: from.id, toId: node.id, x1: from.x + nodeWidth, y1: from.y + nodeHeight / 2, x2: node.x, y2: node.y + nodeHeight / 2 }
  })
  const deepest = Math.max(...placed.map((node) => node.depth))
  return {
    nodes: placed, edges, nodeWidth, nodeHeight,
    width: margin * 2 + deepest * columnWidth + nodeWidth,
    height: margin * 2 + Math.max(nextRow, 1) * rowHeight - (rowHeight - nodeHeight),
  }
}
