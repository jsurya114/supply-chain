// Tests for the alert rules. Run with "npm test".
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  advisoryUrl, alertLevel, canSayLooksGood, checkCounts, checksSentence, groupPackages, hasStrongSigns, noVulnerabilitiesHeading, safe, scoreText, signalsWereChecked, suspiciousCounts,
} from './alerts.js'

const flag = (signal_id) => ({ signal_id, category: 'health', points: 0.2, reason: 'because' })
const pkg = (changes = {}) => ({ key: 'a@1', name: 'a', version: '1', score: 0, flags: [], malicious: null, incomplete: false, incomplete_reasons: [], ...changes })
const checked = { signals_checked: true, incomplete_packages: 0, malware_packages: 0, unchecked_count: 0, unavailable_count: 0, partial_count: 0, skipped_for_time_count: 0 }

test('a malware finding is always "malware"', () => {
  assert.equal(alertLevel(pkg({ malicious: { ids: ['MAL-1'] } })), 'malware')
})

test('each strong flag puts a package under "Needs attention"', () => {
  for (const id of ['install_script_dangerous', 'typosquat_lookalike_name', 'health_new_package']) {
    assert.equal(alertLevel(pkg({ flags: [flag(id)] })), 'attention', id)
  }
})

test('weak flags are "worth a look"', () => {
  for (const id of ['install_script_mentions_download', 'install_script_too_long', 'health_low_downloads', 'health_abandoned', 'health_minor_signs']) {
    assert.equal(alertLevel(pkg({ flags: [flag(id)] })), 'worth', id)
  }
})

test('a lone publisher change is only information', () => {
  assert.equal(alertLevel(pkg({ flags: [flag('health_publisher_changed')] })), 'info')
})

test('a publisher change with another weak flag is "worth a look"; with a strong flag it is "attention"', () => {
  assert.equal(alertLevel(pkg({ flags: [flag('health_publisher_changed'), flag('health_low_downloads')] })), 'worth')
  assert.equal(alertLevel(pkg({ flags: [flag('health_publisher_changed'), flag('typosquat_lookalike_name')] })), 'attention')
})

test('a signal the page does not know is not hidden', () => {
  assert.equal(alertLevel(pkg({ flags: [flag('some_future_signal')] })), 'worth')
})

test('no flags and no malware is no alert; null flags (old scan) do not crash', () => {
  assert.equal(alertLevel(pkg()), null)
  assert.equal(alertLevel(pkg({ flags: null })), null)
})

test('the checks count as run only when signals_checked is exactly true', () => {
  assert.equal(signalsWereChecked({ signals_checked: true }), true)
  for (const value of [false, null, undefined, 'true', 1]) assert.equal(signalsWereChecked({ signals_checked: value }), false)
  assert.equal(signalsWereChecked(undefined), false)
})

test('an old scan has no groups, so the page cannot show an empty alert list', () => {
  assert.equal(groupPackages({ signals_checked: false }, [pkg()]), null)
  assert.equal(groupPackages(checked, null), null)
  assert.equal(suspiciousCounts(null), null)
})

test('groups: malware and attention are suspicious, worth is the smaller line, info is not counted', () => {
  const groups = groupPackages(checked, [
    pkg({ key: 'm', malicious: { ids: ['MAL-1'] } }),
    pkg({ key: 's', flags: [flag('install_script_dangerous')] }),
    pkg({ key: 'w', flags: [flag('health_abandoned')] }),
    pkg({ key: 'i', flags: [flag('health_publisher_changed')] }),
    pkg({ key: 'u', incomplete: true }),
    pkg({ key: 'c' }),
  ])
  assert.deepEqual(Object.fromEntries(Object.entries(groups).map(([name, list]) => [name, list.map((p) => p.key)])), {
    malware: ['m'], attention: ['s'], worth: ['w'], info: ['i'], unchecked: ['u'],
  })
  assert.deepEqual(suspiciousCounts(groups), { suspicious: 2, worthALook: 1 })
})

test('an incomplete package that also has a flag is listed with its flag, not twice', () => {
  const groups = groupPackages(checked, [pkg({ flags: [flag('health_abandoned')], incomplete: true })])
  assert.equal(groups.worth.length, 1)
  assert.equal(groups.unchecked.length, 0)
})

test('"no warning signs" is said only when nothing is incomplete', () => {
  const none = groupPackages(checked, [pkg()])
  assert.equal(checksSentence(checked, none), 'No warning signs found in the checks that ran.')
  const gaps = { ...checked, incomplete_packages: 3 }
  const sentence = checksSentence(gaps, groupPackages(gaps, [pkg({ incomplete: true })]))
  assert.equal(sentence, '3 packages could not be fully checked, so this is not a clean result.')
  assert.ok(!sentence.includes('No warning signs'))
  assert.match(checksSentence({ ...checked, incomplete_packages: 1 }, none), /^1 package could not be fully checked/)
})

test('an old scan says the checks were not run', () => {
  assert.equal(checksSentence({ signals_checked: false }, null), 'Warning-sign checks were not run for this older scan.')
  assert.equal(checksSentence({}, null), 'Warning-sign checks were not run for this older scan.')
})

test('the four counts appear in plain words only when above zero, each with a meaning', () => {
  assert.deepEqual(checkCounts(checked), [])
  assert.deepEqual(checkCounts({ signals_checked: false, unavailable_count: 5 }), [])
  const rows = checkCounts({ ...checked, unchecked_count: 1, unavailable_count: 2, partial_count: 1, skipped_for_time_count: 7 })
  assert.deepEqual(rows.map((row) => row.text), [
    '1 package not checked for malware',
    'Registry unavailable for 2 packages',
    'Registry facts only partly read for 1 package',
    '7 packages skipped for time',
  ])
  assert.ok(rows.every((row) => row.meaning.length > 20))
})

test('an incomplete package with score 0 never shows a plain 0', () => {
  assert.equal(scoreText(pkg({ score: 0, incomplete: true })), '0 (not fully checked)')
  assert.equal(scoreText(pkg({ score: 0 })), '0')
  assert.equal(scoreText(pkg({ score: 14, incomplete: true })), '14')
})

test('"Nice work" only when nothing could hide a problem', () => {
  const none = groupPackages(checked, [pkg()])
  assert.equal(noVulnerabilitiesHeading(checked, none), 'No vulnerabilities found. Nice work.')
  assert.equal(noVulnerabilitiesHeading({ signals_checked: false }, null), 'No known vulnerabilities found.')
  const gaps = { ...checked, incomplete_packages: 1 }
  assert.equal(noVulnerabilitiesHeading(gaps, groupPackages(gaps, [pkg({ incomplete: true })])), 'No known vulnerabilities found.')
})

test('advisory links are built from safe ids only', () => {
  assert.equal(advisoryUrl('MAL-2025-20690'), 'https://osv.dev/vulnerability/MAL-2025-20690')
  for (const bad of ['', 'javascript:alert(1)', 'a b', '../x', 'MAL-1/../../evil', '<script>', null, undefined, 5, 'x'.repeat(200)]) {
    assert.equal(advisoryUrl(bad), null, String(bad))
  }
})

test('invisible and right-to-left control characters are shown as visible escapes', () => {
  assert.equal(safe('a\u202Eb'), 'a\\u202eb')
  assert.equal(safe('x\u200By'), 'x\\u200by')
  assert.equal(safe('plain <b>text</b> é 漢字'), 'plain <b>text</b> é 漢字') // ordinary text is untouched, and never turned into HTML
  assert.equal(safe(null), '')
  assert.equal(safe(42), '42')
})

test('"looking good" needs the checks run, nothing incomplete, no malware and no strong sign', () => {
  const clean = groupPackages(checked, [pkg()])
  assert.equal(canSayLooksGood(checked, clean), true)
  // a strong flag on a package whose score is still Low
  const strong = groupPackages(checked, [pkg({ flags: [flag('install_script_dangerous')] })])
  assert.equal(canSayLooksGood(checked, strong), false)
  assert.equal(hasStrongSigns(strong), true)
  // weak flags alone do not block it
  assert.equal(canSayLooksGood(checked, groupPackages(checked, [pkg({ flags: [flag('health_abandoned')] })])), true)
  // vulnerable packages with incomplete checks
  const gaps = { ...checked, incomplete_packages: 2 }
  assert.equal(canSayLooksGood(gaps, groupPackages(gaps, [pkg({ incomplete: true })])), false)
  // older scan, malware count, missing groups
  assert.equal(canSayLooksGood({ signals_checked: false }, null), false)
  assert.equal(canSayLooksGood({ ...checked, malware_packages: 1 }, clean), false)
  assert.equal(canSayLooksGood(checked, null), false)
  assert.equal(hasStrongSigns(null), false)
})
