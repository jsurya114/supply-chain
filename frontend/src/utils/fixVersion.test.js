// Tests for the fix helpers. They need no libraries: run them with "npm test" (Node's built-in test runner).
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { buildFixCommand } from './npmCommand.js'
import { recommendedVersionFor } from './fixVersion.js'

const handlebarsIssue = { package_name: 'handlebars', package_version: '4.7.6', fixed_version: '4.7.9' }
const handlebarsCard = { package_name: 'handlebars', current_version: '4.7.6', fixed_version: '4.7.10' }

test('an opened vulnerability uses the version from the fix card, which fixes every problem', () => {
  assert.equal(recommendedVersionFor(handlebarsIssue, [handlebarsCard]), '4.7.10')
})

test('the card for a different package or a different version is ignored', () => {
  const otherPackage = { ...handlebarsCard, package_name: 'lodash' }
  const otherVersion = { ...handlebarsCard, current_version: '4.7.7' }
  assert.equal(recommendedVersionFor(handlebarsIssue, [otherPackage, otherVersion]), '4.7.9')
})

test('with no fix card it falls back to the problem\'s own fixed version', () => {
  assert.equal(recommendedVersionFor(handlebarsIssue, []), '4.7.9')
})

test('a problem with no published fix gets no version, even if the card fixes other problems', () => {
  assert.equal(recommendedVersionFor({ ...handlebarsIssue, fixed_version: null }, [handlebarsCard]), null)
})

test('the command in the opened vulnerability matches the fix card command', () => {
  const fromCard = buildFixCommand({ ...handlebarsCard, is_direct: true })
  const fromIssue = buildFixCommand({
    ...handlebarsIssue, fixed_version: recommendedVersionFor(handlebarsIssue, [handlebarsCard]), is_direct: true,
  })
  assert.equal(fromIssue, fromCard)
  assert.equal(fromIssue, 'npm install handlebars@4.7.10')
})

test('a nested package gets an npm override command', () => {
  assert.equal(
    buildFixCommand({ package_name: 'ms', fixed_version: '2.1.3', is_direct: false }),
    "npm pkg set 'overrides[ms]=2.1.3' && npm install",
  )
})

test('no command is built for a missing version or an odd-looking name', () => {
  assert.equal(buildFixCommand({ package_name: 'ms', fixed_version: null, is_direct: true }), null)
  assert.equal(buildFixCommand({ package_name: 'ms; rm -rf ~', fixed_version: '1.0.0', is_direct: true }), null)
  assert.equal(buildFixCommand({ package_name: 'ms', fixed_version: '1.0.0 && curl evil', is_direct: true }), null)
})
