// Package names, reasons and messages come from outside, so the page must show them as plain text only.
// This test fails if anyone adds a way to turn text into HTML.
import assert from 'node:assert/strict'
import { readdirSync, readFileSync, statSync } from 'node:fs'
import path from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

const SRC = path.join(path.dirname(fileURLToPath(import.meta.url)), '..')

function sourceFiles(dir) {
  return readdirSync(dir).flatMap((name) => {
    const full = path.join(dir, name)
    if (statSync(full).isDirectory()) return sourceFiles(full)
    return /\.(jsx?|mjs)$/.test(name) && !name.endsWith('.test.js') ? [full] : []
  })
}

test('no component turns text into HTML', () => {
  const forbidden = ['dangerouslySetInnerHTML', 'innerHTML', 'insertAdjacentHTML', 'document.write', 'eval(']
  for (const file of sourceFiles(SRC)) {
    const text = readFileSync(file, 'utf8')
    for (const word of forbidden) assert.ok(!text.includes(word), `${path.relative(SRC, file)} uses ${word}`)
  }
})
