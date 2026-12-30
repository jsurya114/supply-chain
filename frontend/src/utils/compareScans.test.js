// Tests for comparing two scans. Run with "npm test".
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { compareScans, describeScoreChange, listProblems, upgradeSentence } from './compareScans.js'

const checked = (score = 40) => ({ project_score: score, signals_checked: true })
const old = (score = 40) => ({ project_score: score, signals_checked: false })
const pkg = (name, version, changes = {}) => ({
  key: `${name}@${version}`, name, version, flags: [], malicious: null, incomplete: false, registry_status: 'complete', malware_checked: true, ...changes,
})
const vuln = (name, version, id) => ({ id, cve_ids: [], package_key: `${name}@${version}`, package_name: name, package_version: version })
const flag = (signal_id, reason = 'because') => ({ signal_id, category: 'health', points: 0.2, reason })
const scanOf = (summary, packages, vulnerabilities = []) => ({ summary, packages, vulnerabilities })
const texts = (list) => list.map((problem) => problem.key)

test('new, fixed and unchanged vulnerabilities', () => {
  const previous = scanOf(checked(), [pkg('a', '1'), pkg('b', '1')], [vuln('a', '1', 'V1'), vuln('b', '1', 'V2')])
  const current = scanOf(checked(), [pkg('a', '1'), pkg('b', '1'), pkg('c', '1')], [vuln('a', '1', 'V1'), vuln('c', '1', 'V3')])
  const result = compareScans(previous, current)
  assert.deepEqual(texts(result.unchanged), ['v|a@1|V1'])
  assert.deepEqual(texts(result.newProblems), ['v|c@1|V3'])
  assert.deepEqual(texts(result.fixed), ['v|b@1|V2'])
  assert.deepEqual(result.couldNotCompare, [])
})

test('a package that is no longer used counts as fixed, and says so', () => {
  const previous = scanOf(checked(), [pkg('gone', '1')], [vuln('gone', '1', 'V1')])
  const current = scanOf(checked(), [])
  const [fixed] = compareScans(previous, current).fixed
  assert.equal(fixed.note, 'This package is no longer used.')
})

test('an upgrade is one plain line: "lodash 4.17.15 to 4.17.21: 3 problems fixed"', () => {
  const previous = scanOf(checked(), [pkg('lodash', '4.17.15')], [vuln('lodash', '4.17.15', 'V1'), vuln('lodash', '4.17.15', 'V2'), vuln('lodash', '4.17.15', 'V3')])
  const current = scanOf(checked(), [pkg('lodash', '4.17.21')])
  const result = compareScans(previous, current)
  assert.equal(result.upgrades.length, 1)
  assert.equal(upgradeSentence(result.upgrades[0]), 'lodash 4.17.15 to 4.17.21: 3 problems fixed')
  assert.deepEqual(result.fixed, []) // not repeated as a pile of Fixed
  assert.deepEqual(result.newProblems, [])
})

test('an upgrade whose new version has problems says so, in the same line', () => {
  const previous = scanOf(checked(), [pkg('x', '1.0.0')], [vuln('x', '1.0.0', 'V1')])
  const current = scanOf(checked(), [pkg('x', '2.0.0')], [vuln('x', '2.0.0', 'V9')])
  const [upgrade] = compareScans(previous, current).upgrades
  assert.equal(upgradeSentence(upgrade), 'x 1.0.0 to 2.0.0: 1 problem fixed, 1 new problem')
  assert.equal(upgradeSentence({ name: 'y', from: '1', to: '2', fixed: [], introduced: [] }), 'y 1 to 2: no problems fixed')
})

test('a package with two versions that changes more than one is not guessed at: its problems stay in the lists', () => {
  const previous = scanOf(checked(), [pkg('d', '1'), pkg('d', '2')], [vuln('d', '1', 'V1'), vuln('d', '2', 'V2')])
  const current = scanOf(checked(), [pkg('d', '3'), pkg('d', '4')])
  const result = compareScans(previous, current)
  assert.equal(result.upgrades.length, 0)
  assert.equal(result.fixed.length, 2)
})

test('a warning sign that disappears is fixed only if the package was fully checked this time', () => {
  const previous = scanOf(checked(), [pkg('a', '1', { flags: [flag('health_abandoned')] }), pkg('b', '1', { flags: [flag('health_abandoned')] })])
  const current = scanOf(checked(), [pkg('a', '1'), pkg('b', '1', { incomplete: true, registry_status: 'unavailable' })])
  const result = compareScans(previous, current)
  assert.deepEqual(texts(result.fixed), ['f|a@1|health_abandoned'])
  assert.deepEqual(texts(result.couldNotCompare), ['f|b@1|health_abandoned'])
  assert.match(result.couldNotCompare[0].note, /not fully checked this time/)
})

test('a malware report that disappears is fixed only if the malware check ran this time', () => {
  const finding = { ids: ['MAL-1'] }
  const previous = scanOf(checked(), [pkg('m', '1', { malicious: finding })])
  const unchecked = compareScans(previous, scanOf(checked(), [pkg('m', '1', { malware_checked: false, incomplete: true })]))
  assert.equal(unchecked.fixed.length, 0)
  assert.equal(unchecked.couldNotCompare.length, 1)
  const clean = compareScans(previous, scanOf(checked(), [pkg('m', '1')]))
  assert.equal(clean.fixed.length, 1)
})

test('a new warning sign on a package the last scan could not check says so', () => {
  const previous = scanOf(checked(), [pkg('a', '1', { incomplete: true, registry_status: 'unavailable' })])
  const current = scanOf(checked(), [pkg('a', '1', { flags: [flag('health_abandoned')] })])
  const [problem] = compareScans(previous, current).newProblems
  assert.equal(problem.note, 'The previous scan did not fully check this package.')
})

test('if either scan is an older scan, only vulnerabilities are compared, and that is said', () => {
  const previous = scanOf(old(), [pkg('a', '1', { flags: null })], [vuln('a', '1', 'V1')])
  const current = scanOf(checked(), [pkg('a', '1', { flags: [flag('health_abandoned')] })], [vuln('a', '1', 'V1')])
  const result = compareScans(previous, current)
  assert.equal(result.flagsCompared, false)
  assert.deepEqual(texts(result.unchanged), ['v|a@1|V1'])
  assert.deepEqual(result.newProblems, []) // the new flag is NOT called "new": the old scan never looked for it
  assert.match(result.notes[0], /did not run the warning-sign checks/)
  const reverse = compareScans(current, previous)
  assert.equal(reverse.flagsCompared, false)
  assert.deepEqual(reverse.fixed, []) // and a flag missing from an old scan is NOT "fixed"
})

test('score change in words', () => {
  assert.equal(describeScoreChange(57, 62), 'The score went up from 57 to 62 (up 5).')
  assert.equal(describeScoreChange(62, 57), 'The score went down from 62 to 57 (down 5).')
  assert.equal(describeScoreChange(40, 40), 'The score is unchanged at 40.')
})

test('listing problems tolerates scans with no packages or null fields', () => {
  const { problems } = listProblems({ packages: null, vulnerabilities: null }, true)
  assert.equal(problems.size, 0)
  const withNulls = listProblems(scanOf(old(), [pkg('a', '1', { flags: null })], [vuln('a', '1', 'V1')]), true)
  assert.equal(withNulls.problems.size, 1)
})

test('hostile text stays a plain string', () => {
  const evil = '<img src=x onerror=alert(1)>'
  const result = compareScans(scanOf(checked(), []), scanOf(checked(), [pkg(evil, '1')], [vuln(evil, '1', 'V1')]))
  assert.equal(typeof result.newProblems[0].text, 'string')
  assert.ok(result.newProblems[0].text.includes('<img'))
})

test('an upgrade to a version that was not fully checked does not call its old warning signs or malware fixed (found by review)', () => {
  const previous = scanOf(checked(), [pkg('x', '1', { flags: [flag('health_abandoned')], malicious: { ids: ['MAL-1'] } })], [vuln('x', '1', 'V1')])
  const cases = [
    // the malware check did not run: neither the malware report nor the warning sign can be called fixed
    { notChecked: { malware_checked: false, incomplete: true }, fixed: ['v|x@1|V1'], couldNot: ['m|x@1', 'f|x@1|health_abandoned'] },
    // only the registry failed: the malware check did run, so a malware report that is gone really is gone
    { notChecked: { registry_status: 'unavailable', incomplete: true }, fixed: ['v|x@1|V1', 'm|x@1'], couldNot: ['f|x@1|health_abandoned'] },
  ]
  for (const { notChecked, fixed, couldNot } of cases) {
    const result = compareScans(previous, scanOf(checked(), [pkg('x', '2', notChecked)]))
    const [upgrade] = result.upgrades
    assert.deepEqual(texts(upgrade.fixed), fixed)
    assert.deepEqual(texts(result.couldNotCompare), couldNot)
    assert.ok(result.couldNotCompare.every((problem) => /new version \(2\) was not fully checked/.test(problem.note)))
    assert.equal(upgrade.notFullyChecked, true)
    assert.match(upgradeSentence(upgrade), /The new version was not fully checked/)
  }
  // a fully checked new version: everything is fixed, and no warning
  const clean = compareScans(previous, scanOf(checked(), [pkg('x', '2')]))
  assert.equal(clean.upgrades[0].fixed.length, 3)
  assert.equal(clean.couldNotCompare.length, 0)
  assert.equal(clean.upgrades[0].notFullyChecked, false)
  assert.doesNotMatch(upgradeSentence(clean.upgrades[0]), /not fully checked/)
})

test('an upgrade to a not fully checked version with nothing to fix still says so, never just "no problems fixed"', () => {
  const previous = scanOf(checked(), [pkg('y', '1')])
  const [upgrade] = compareScans(previous, scanOf(checked(), [pkg('y', '2', { registry_status: 'unavailable', incomplete: true })])).upgrades
  assert.match(upgradeSentence(upgrade), /^y 1 to 2: no problems fixed\. The new version was not fully checked/)
})

test('between older scans an upgrade makes no claim about warning signs', () => {
  const [upgrade] = compareScans(scanOf(old(), [pkg('z', '1', { flags: null })]), scanOf(checked(), [pkg('z', '2', { incomplete: true })])).upgrades
  assert.equal(upgrade.notFullyChecked, false)
})
