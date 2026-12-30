// Tests for the trend chart helpers. Run with "npm test".
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { chartState, groupByProject, isPlottable, KIND_WORDS, leftOutCount, pointKind, previousScanOf, trendPoints } from './trend.js'

let nextId = 1
const scan = (changes = {}) => ({
  id: nextId++, project_name: 'shop', source: 'package-lock.json', created_at: `2026-12-0${nextId}T10:00:00+00:00`, status: 'completed',
  project_score: 40, project_label: 'Medium', vulnerable_packages: 3, signals_checked: true, malware_packages: 0, incomplete_packages: 0, ...changes,
})

test('only finished scans with a score are plotted', () => {
  assert.equal(isPlottable(scan()), true)
  assert.equal(isPlottable(scan({ status: 'failed', project_score: null })), false)
  assert.equal(isPlottable(scan({ status: 'running', project_score: null })), false)
  assert.equal(isPlottable(scan({ project_score: null })), false)
  assert.equal(isPlottable(scan({ project_score: 0 })), true) // a score of 0 is a real score
})

test('scans are grouped by project name, oldest first, with the newest project first', () => {
  const a1 = scan({ project_name: 'a', created_at: '2026-12-01T10:00:00+00:00' })
  const b1 = scan({ project_name: 'b', created_at: '2026-12-02T10:00:00+00:00' })
  const a2 = scan({ project_name: 'a', created_at: '2026-12-03T10:00:00+00:00' })
  const groups = groupByProject([a2, b1, a1]) // the list arrives newest first, in any order
  assert.deepEqual(groups.map((g) => g.name), ['a', 'b'])
  assert.deepEqual(groups[0].scans.map((s) => s.id), [a1.id, a2.id])
  assert.equal(groups[0].latest.id, a2.id)
})

test('two different projects with the same name are shown together (grouping is by name only)', () => {
  const upload = scan({ project_name: 'app', source: 'package-lock.json' })
  const github = scan({ project_name: 'app', source: 'https://github.com/x/app' })
  assert.equal(groupByProject([upload, github]).length, 1)
})

test('failed and running scans are left out of the groups and counted', () => {
  const list = [scan(), scan({ status: 'failed', project_score: null }), scan({ status: 'running', project_score: null, project_name: 'other' })]
  assert.equal(groupByProject(list).length, 1)
  assert.equal(leftOutCount(list), 2)
})

test('same-second scans are ordered by id', () => {
  const first = scan({ created_at: '2026-12-01T10:00:00+00:00' })
  const second = scan({ created_at: '2026-12-01T10:00:00+00:00' })
  assert.deepEqual(groupByProject([second, first])[0].scans.map((s) => s.id), [first.id, second.id])
})

test('older scans and not fully checked scans are marked, never drawn as plain points', () => {
  assert.equal(pointKind(scan()), 'checked')
  assert.equal(pointKind(scan({ signals_checked: false, malware_packages: null, incomplete_packages: null })), 'older')
  assert.equal(pointKind(scan({ signals_checked: undefined })), 'older')
  assert.equal(pointKind(scan({ incomplete_packages: 2 })), 'incomplete')
  assert.equal(pointKind(scan({ incomplete_packages: null })), 'checked') // checks ran, nothing recorded as incomplete
  for (const kind of ['older', 'incomplete', 'checked']) assert.ok(KIND_WORDS[kind].length > 5)
})

test('points carry the numbers the chart and the table need', () => {
  const [point] = trendPoints([scan({ project_score: 62, project_label: 'High', vulnerable_packages: 4 })])
  assert.equal(point.score, 62)
  assert.equal(point.label, 'High')
  assert.equal(point.vulnerable, 4)
  assert.equal(point.kind, 'checked')
})

test('no scans: nothing to plot; one scan: a single card, never an empty chart; two or more: a trend', () => {
  assert.equal(chartState([]), 'none')
  assert.equal(chartState(trendPoints([scan()])), 'one')
  assert.equal(chartState(trendPoints([scan(), scan()])), 'trend')
})

test('the previous scan is the one of the same project just before this one', () => {
  const a1 = scan({ project_name: 'a', created_at: '2026-12-01T10:00:00+00:00' })
  const b1 = scan({ project_name: 'b', created_at: '2026-12-02T10:00:00+00:00' })
  const a2 = scan({ project_name: 'a', created_at: '2026-12-03T10:00:00+00:00' })
  const failed = scan({ project_name: 'a', created_at: '2026-12-04T10:00:00+00:00', status: 'failed', project_score: null })
  const a3 = scan({ project_name: 'a', created_at: '2026-12-05T10:00:00+00:00' })
  const list = [a3, failed, a2, b1, a1]
  assert.equal(previousScanOf(list, a3.id).id, a2.id) // the failed scan is skipped
  assert.equal(previousScanOf(list, a2.id).id, a1.id)
  assert.equal(previousScanOf(list, a1.id), null) // the first scan of a project
  assert.equal(previousScanOf(list, b1.id), null)
  assert.equal(previousScanOf(list, 99999), null) // not in the list
})
