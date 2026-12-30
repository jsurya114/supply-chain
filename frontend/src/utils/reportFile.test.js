// Tests for the downloaded report's file name. Run with "npm test".
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { safeReportFileName } from './reportFile.js'

test('a normal name from the server is kept', () => {
  assert.equal(safeReportFileName('attachment; filename="report-my-shop-12.pdf"', 12), 'report-my-shop-12.pdf')
})

test('a missing header falls back to the scan id', () => {
  assert.equal(safeReportFileName(null, 12), 'report-12.pdf')
  assert.equal(safeReportFileName('attachment', 12), 'report-12.pdf')
})

test('an unusual name is never used', () => {
  for (const bad of ['../../evil.pdf', 'a/b.pdf', 'a\\b.pdf', 'x.exe', 'x.pdf.exe', '.hidden.pdf', 'a..b.pdf', 'name with space.pdf', '']) {
    assert.equal(safeReportFileName(`attachment; filename="${bad}"`, 7), 'report-7.pdf', bad)
  }
})

test('the fallback uses a number even if the id is odd text', () => {
  assert.equal(safeReportFileName(null, '12; rm -rf'), 'report-NaN.pdf')
})
