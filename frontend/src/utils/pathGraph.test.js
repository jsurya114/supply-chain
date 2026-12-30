// Tests for the route tree and its layout. Run with "npm test".
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { buildPathTree, isRisky, layoutPathTree, MAX_DEPTH, nodeStates, parseKey, routeTo, shorten } from './pathGraph.js'

const pkg = (key, chain, changes = {}) => {
  const { name, version } = parseKey(key)
  return {
    key, name, version, is_direct: chain.length === 1, introduced_via: chain, score: 10, label: 'Low', vulnerability_count: 1, highest_cvss: 7.5,
    flags: [], malicious: null, incomplete: false, ...changes,
  }
}
const clean = (key, chain) => pkg(key, chain, { vulnerability_count: 0, highest_cvss: null, score: 0 })

test('keys are split at the last @, scoped names included', () => {
  assert.deepEqual(parseKey('express@4.17.1'), { name: 'express', version: '4.17.1' })
  assert.deepEqual(parseKey('@scope/pkg@1.0.0-beta.1'), { name: '@scope/pkg', version: '1.0.0-beta.1' })
  assert.deepEqual(parseKey('weird'), { name: 'weird', version: '' })
})

test('risky means a vulnerability, a malware finding or any flag; old scans (null flags) still work', () => {
  assert.equal(isRisky(pkg('a@1', ['a@1'])), true)
  assert.equal(isRisky(clean('a@1', ['a@1'])), false)
  assert.equal(isRisky({ ...clean('a@1', ['a@1']), malicious: { ids: ['MAL-1'] } }), true)
  assert.equal(isRisky({ ...clean('a@1', ['a@1']), flags: [{ signal_id: 'x' }] }), true)
  assert.equal(isRisky({ ...clean('a@1', ['a@1']), flags: null, malicious: null }), false)
  assert.equal(isRisky({ ...clean('a@1', ['a@1']), incomplete: true }), false) // incomplete alone is not drawn
})

test('node words: malware, strong or weak signs, vulnerability, not fully checked', () => {
  const states = nodeStates(pkg('a@1', ['a@1'], {
    malicious: { ids: ['MAL-1'] }, flags: [{ signal_id: 'install_script_dangerous' }], incomplete: true, highest_cvss: 9.8,
  }))
  assert.deepEqual(states, ['Malware', 'Vulnerable (CVSS 9.8)', 'Not fully checked']) // malware already outranks "needs attention"
  const flagged = nodeStates(pkg('a@1', ['a@1'], { vulnerability_count: 0, flags: [{ signal_id: 'install_script_dangerous' }] }))
  assert.deepEqual(flagged, ['Needs attention'])
  assert.deepEqual(nodeStates(pkg('a@1', ['a@1'], { vulnerability_count: 0, flags: [{ signal_id: 'health_abandoned' }] })), ['Worth a look'])
  assert.deepEqual(nodeStates(pkg('a@1', ['a@1'], { vulnerability_count: 0, flags: [{ signal_id: 'health_publisher_changed' }] })), ['Information'])
  assert.deepEqual(nodeStates(clean('a@1', ['a@1'])), [])
  assert.deepEqual(nodeStates(pkg('a@1', ['a@1'], { highest_cvss: null })), ['Vulnerable'])
})

test('shared stretches are drawn once and the packages on the way are plain pass-through nodes', () => {
  const packages = [
    pkg('a@1', ['a@1'], { vulnerability_count: 0, flags: [{ signal_id: 'health_abandoned' }] }),
    pkg('c@1', ['a@1', 'b@1', 'c@1']),
    pkg('d@1', ['a@1', 'b@1', 'd@1']),
    clean('b@1', ['a@1', 'b@1']), // not risky: only a pass-through node
  ]
  const tree = buildPathTree(packages)
  assert.deepEqual(tree.nodes.map((node) => node.key), [null, 'a@1', 'b@1', 'c@1', 'd@1'])
  const [, a, b, c, d] = tree.nodes
  assert.deepEqual([a.isTarget, b.isTarget, c.isTarget, d.isTarget], [true, false, true, true])
  assert.equal(b.children.length, 2)
  assert.deepEqual([a.depth, b.depth, c.depth], [1, 2, 3])
  assert.deepEqual([a.isDirect, b.isDirect, c.isDirect], [true, false, false])
  assert.equal(tree.totalRisky, 3)
})

test('a risky or unchecked package on the way is never shown as plain "passes through"', () => {
  // 12 risky packages; the weakest one (a@1) is only drawn as a stop when it is among the worst 10, but it is on the way to the others
  const parent = pkg('a@1', ['a@1'], { score: 1 })
  const children = Array.from({ length: 11 }, (_, index) => pkg(`c${index}@1`, ['a@1', `c${index}@1`], { score: 50 + index }))
  const tree = buildPathTree([parent, ...children], 10)
  const a = tree.nodes.find((node) => node.key === 'a@1')
  assert.equal(a.isTarget, false) // not one of the worst 10
  assert.equal(a.isRisky, true)
  assert.deepEqual(a.states, ['Vulnerable (CVSS 7.5)']) // but it still says what it is

  const incompleteOnTheWay = buildPathTree([
    { ...clean('x@1', ['x@1']), incomplete: true },
    pkg('y@1', ['x@1', 'y@1']),
  ])
  assert.deepEqual(incompleteOnTheWay.nodes.find((node) => node.key === 'x@1').states, ['Not fully checked'])

  const unknownOnTheWay = buildPathTree([pkg('y@1', ['ghost@9', 'y@1'])])
  assert.deepEqual(unknownOnTheWay.nodes.find((node) => node.key === 'ghost@9').states, ['Not fully checked'])
  assert.equal(unknownOnTheWay.nodes.find((node) => node.key === 'ghost@9').isRisky, false)

  const clean_ = buildPathTree([clean('z@1', ['z@1']), pkg('y@1', ['z@1', 'y@1'])])
  assert.deepEqual(clean_.nodes.find((node) => node.key === 'z@1').states, []) // truly clean: plain pass-through
})

test('a risky package that is also on the way to another one is both a target and a parent', () => {
  const tree = buildPathTree([pkg('a@1', ['a@1']), pkg('b@1', ['a@1', 'b@1'])])
  assert.equal(tree.nodes.find((node) => node.key === 'a@1').isTarget, true)
  assert.equal(tree.nodes.length, 3)
})

test('two versions of one package are two nodes, each told how many versions there are', () => {
  const tree = buildPathTree([pkg('debug@2.6.9', ['express@4', 'debug@2.6.9']), pkg('debug@4.3.4', ['mocha@10', 'debug@4.3.4'])])
  const debugs = tree.nodes.filter((node) => node.name === 'debug')
  assert.deepEqual(debugs.map((node) => node.version).sort(), ['2.6.9', '4.3.4'])
  assert.ok(debugs.every((node) => node.versionCount === 2))
  assert.equal(tree.nodes.find((node) => node.name === 'express').versionCount, 1)
})

test('the worst packages are drawn first, "show more" is a bigger limit, and nothing is lost', () => {
  const packages = Array.from({ length: 25 }, (_, index) => pkg(`p${index}@1`, [`p${index}@1`], { score: index }))
  const first = buildPathTree(packages)
  assert.equal(first.shownCount, 10)
  assert.equal(first.totalRisky, 25)
  assert.equal(first.hasMore, true)
  assert.deepEqual(first.nodes.filter((node) => node.isTarget).map((node) => node.pkg.score), [24, 23, 22, 21, 20, 19, 18, 17, 16, 15])
  const all = buildPathTree(packages, 30)
  assert.equal(all.shownCount, 25)
  assert.equal(all.hasMore, false)
})

test('a package with no chain is drawn straight under the project; a chain that does not end at it is fixed', () => {
  const noChain = buildPathTree([{ ...pkg('a@1', ['a@1']), introduced_via: undefined }])
  assert.deepEqual(noChain.nodes.map((node) => node.key), [null, 'a@1'])
  const wrongEnd = buildPathTree([pkg('b@1', ['a@1'])])
  assert.deepEqual(wrongEnd.nodes.map((node) => node.key), [null, 'a@1', 'b@1'])
})

test('a route that is too long to draw goes straight under the project and says so', () => {
  const chain = Array.from({ length: MAX_DEPTH + 5 }, (_, index) => `n${index}@1`)
  const tree = buildPathTree([pkg(chain[chain.length - 1], chain)])
  assert.equal(tree.nodes.length, 2)
  assert.equal(tree.nodes[1].routeTooLong, true)
})

test('an older scan (no flags, no malware, no incomplete info) still gets routes for its vulnerable packages', () => {
  const old = { ...pkg('lodash@4.17.15', ['lodash@4.17.15']), flags: null, malicious: null, incomplete: null }
  const tree = buildPathTree([old, { ...clean('safe@1', ['safe@1']), flags: null, malicious: null, incomplete: null }])
  assert.deepEqual(tree.nodes.map((node) => node.key), [null, 'lodash@4.17.15'])
  assert.deepEqual(tree.nodes[1].states, ['Vulnerable (CVSS 7.5)'])
})

test('hostile names stay plain strings and nothing crashes', () => {
  const hostile = '<img src=x onerror=alert(1)>\u202E@1.0.0'
  const tree = buildPathTree([pkg(hostile, [hostile])])
  assert.equal(typeof tree.nodes[1].name, 'string')
  assert.ok(tree.nodes[1].name.includes('<img'))
  assert.equal(shorten('x'.repeat(100), 10).length, 10)
  assert.equal(shorten('short', 10), 'short')
  assert.equal(shorten('😀'.repeat(20), 5), '😀😀😀😀…') // counts characters, not UTF-16 halves
})

test('the route to a node runs from the project down', () => {
  const tree = buildPathTree([pkg('c@1', ['a@1', 'b@1', 'c@1'])])
  const target = tree.nodes.find((node) => node.key === 'c@1')
  assert.deepEqual(routeTo(tree, target.id).map((node) => node.key), [null, 'a@1', 'b@1', 'c@1'])
  assert.deepEqual(routeTo(tree, 'nope'), [])
})

test('layout: columns by depth, one row per leaf, parents between their children, one edge per node', () => {
  const tree = buildPathTree([pkg('c@1', ['a@1', 'b@1', 'c@1']), pkg('d@1', ['a@1', 'b@1', 'd@1']), pkg('e@1', ['f@1', 'e@1'])])
  const layout = layoutPathTree(tree)
  const find = (key) => layout.nodes.find((node) => node.key === key)
  assert.equal(layout.edges.length, layout.nodes.length - 1)
  assert.deepEqual([find('a@1').x, find('b@1').x, find('c@1').x], [8 + 250, 8 + 500, 8 + 750])
  assert.notEqual(find('c@1').y, find('d@1').y)
  assert.equal(find('b@1').y, (find('c@1').y + find('d@1').y) / 2)
  // no two nodes in the same column share a row
  const seen = new Set(layout.nodes.map((node) => `${node.x}|${node.y}`))
  assert.equal(seen.size, layout.nodes.length)
  assert.ok(layout.width > 0 && layout.height > 0)
  for (const node of layout.nodes) assert.ok(node.x + layout.nodeWidth <= layout.width && node.y + layout.nodeHeight <= layout.height)
})

test('an empty tree (nothing risky) still lays out', () => {
  const tree = buildPathTree([clean('a@1', ['a@1'])])
  assert.equal(tree.nodes.length, 1)
  assert.equal(layoutPathTree(tree).edges.length, 0)
})

test('a 500-package tree builds and lays out fast, whether 10 or all 500 risky packages are drawn', () => {
  // 500 packages in a tree: 20 direct ones, each with nested chains up to depth 8
  const packages = []
  for (let index = 0; index < 500; index++) {
    const depth = (index % 8) + 1
    const chain = [`direct${index % 20}@1.0.0`]
    for (let level = 1; level < depth; level++) chain.push(`mid${index % 20}-${level}@1.0.${index % 3}`)
    if (depth > 1) chain.push(`leaf${index}@1.0.0`)
    packages.push(pkg(chain[chain.length - 1], chain, { score: index % 100 }))
  }
  for (const limit of [10, 500]) {
    const started = performance.now()
    const tree = buildPathTree(packages, limit)
    const layout = layoutPathTree(tree)
    const took = performance.now() - started
    assert.ok(took < 50, `limit ${limit} took ${took.toFixed(1)} ms`)
    assert.equal(tree.shownCount, limit)
    assert.equal(layout.edges.length, layout.nodes.length - 1)
  }
})
