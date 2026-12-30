// responsive-check.mjs: opens every page at every screen size, takes a screenshot,
// and flags layout problems. Think of it as a robot that holds the site up to
// eight differently sized windows and tells us where the water spills over the edge.
//
// Run it (the app on :5173 and the API on :8000 must already be running):
//   node scripts/responsive-check.mjs                 all pages
//   node scripts/responsive-check.mjs --skip=results  leave out the Results pages
//   node scripts/responsive-check.mjs --only=login    only pages whose name starts with "login"
//   node scripts/responsive-check.mjs --widths=320,768
//   node scripts/responsive-check.mjs --zoom=200      laptop screens with the browser zoomed to 200%
//   node scripts/responsive-check.mjs --keyboard      no mouse: can Tab reach everything, and is the focus ring visible?
//
// Output: screenshots/<page>-<width>.png and screenshots/report.json
//         (with --zoom: screenshots/<page>-<width>-zoom200.png and screenshots/report-zoom200.json)
//         (with --keyboard: no screenshots, only screenshots/report-keyboard.json)
import { mkdir, readFile, writeFile } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { chromium } from 'playwright'

// ---------------------------------------------------------------- settings

const APP_URL = process.env.APP_URL || 'http://localhost:5173'
const TEST_NAME = process.env.TEST_NAME || 'Asha Test'
const TEST_EMAIL = process.env.TEST_EMAIL || 'asha@example.com'
const TEST_PASSWORD = process.env.TEST_PASSWORD || 's3cret-pass'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const SCREENSHOT_DIR = path.join(HERE, '..', 'screenshots')
const SAMPLE_PACKAGE_JSON = path.join(HERE, '..', '..', 'sample-project', 'package.json')
// A REAL scan result (flatmap-stream, lodash, left-pad) saved from the live API. Variants below are cut from it.
const REAL_SAMPLE = JSON.parse(await readFile(path.join(HERE, 'sample-scans', 'real-sample.json'), 'utf8'))

// Every screen size we promise to support. "landscape" is a phone turned sideways.
const VIEWPORTS = [
  { width: 320, height: 640 }, // small phone
  { width: 375, height: 667 }, // iPhone
  { width: 414, height: 896 }, // large phone
  { width: 667, height: 375 }, // phone, landscape
  { width: 768, height: 1024 }, // tablet, portrait
  { width: 1024, height: 768 }, // tablet landscape / small laptop
  { width: 1280, height: 800 },
  { width: 1440, height: 900 }, // laptop
  { width: 1920, height: 1080 }, // large desktop
]

// Screens used for the --zoom check. Zooming to 200% makes every pixel twice as big,
// so a 1280px wide laptop has room for only 640px of page.
const LAPTOPS = [
  { width: 1280, height: 800 },
  { width: 1440, height: 900 },
  { width: 1920, height: 1080 },
]

const MIN_TAP_SIZE = 44 // px, the smallest comfortable touch target
const MIN_MOBILE_FONT = 16 // px, below this iOS Safari zooms into inputs
const TOUCH_MAX_WIDTH = 1024 // widths up to here are treated as touch screens
const MOBILE_MAX_WIDTH = 768 // widths up to here must have 16px text

// ---------------------------------------------------------------- the pages
// Each page has a name (used in the file name), a path, whether it needs a login,
// and an optional `prepare` step that puts the page into a particular state
// (an error showing, a file chosen, a menu open...). `prepare` may return 'skip'.

const wrongFile = { name: 'notes.txt', mimeType: 'text/plain', buffer: Buffer.from('hello') }

// A made-up "scan in progress" so the scanning panel stays on screen long enough to photograph.
async function mockRunningScan(page, source) {
  await page.route('**/api/scan/github', (route) =>
    route.fulfill({ json: { scan_id: 9001, status: 'queued' } }))
  await page.route('**/api/scan/9001', (route) =>
    route.fulfill({ json: { scan_id: 9001, status: 'running', stage: 'checking_vulnerabilities', source } }))
}

// A made-up finished scan, for states that are hard to get from a real one.
function mockFinishedScan(page, id, changes) {
  const scan = {
    id, status: 'completed', warning: null, source: 'package-lock.json', project_name: 'tidy-project',
    completed_at: '2026-12-10T09:30:00+00:00', packages: [], vulnerabilities: [], fixes: [],
    summary: { project_score: 0, project_label: 'Low', total_packages: 12, vulnerable_packages: 0, critical_issues: 0 },
    ...changes,
  }
  return page.route(`**/api/scan/${id}`, (route) => route.fulfill({ json: scan }))
}

// The worst case for layout: very long names that have no spaces to wrap at.
const LONG_NAME = '@a-very-long-organisation-name/an-extremely-long-package-name-that-never-seems-to-end'
const LONG_CHAIN = [`${LONG_NAME}-parent@10.20.30-beta.40`, `${LONG_NAME}@10.20.30-beta.40`]
const longNames = {
  project_name: LONG_NAME,
  source: 'https://github.com/a-very-long-organisation-name/a-repository-with-an-extremely-long-name',
  warning: 'Exploit-probability data (EPSS) could not be loaded, so these scores use severity (CVSS) only.',
  summary: { project_score: 100, project_label: 'Critical', total_packages: 123456, vulnerable_packages: 12345, critical_issues: 9999 },
  vulnerabilities: [{
    id: 'GHSA-aaaa-bbbb-cccc', aliases: [], cve_ids: ['CVE-2026-1234567'], package_key: 'long', package_name: LONG_NAME,
    package_version: '10.20.30-beta.40', summary: 'A_summary_without_any_spaces_'.repeat(4), description: `See https://example.com/${'x'.repeat(200)}`,
    cvss_score: 10, cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', cvss_is_estimated: false, severity_label: 'Critical',
    epss_score: 0.97, fixed_version: '10.20.31-beta.41', is_direct: false, introduced_via: LONG_CHAIN,
  }],
  fixes: [{
    package_name: LONG_NAME, current_version: '10.20.30-beta.40', fixed_version: '10.20.31-beta.41', action: '', is_direct: false,
    introduced_via: LONG_CHAIN, vulnerability_ids: ['GHSA-aaaa-bbbb-cccc'], unfixed_vulnerability_ids: ['GHSA-dddd'], risk_score: 100, priority: 100,
  }],
}


// ---------------------------------------------------------------- Part 2 states (made from the real sample scan)
// The real sample has: flatmap-stream (a real MAL- malware report), lodash (known vulnerabilities, fully checked),
// left-pad (registry unavailable on purpose, so "not fully checked"). Each variant below is cut from it.
const copy = (value) => JSON.parse(JSON.stringify(value))
const samplePackage = (name) => copy(REAL_SAMPLE.packages.find((p) => p.name === name))
const sampleVulnerabilities = (name) => copy(REAL_SAMPLE.vulnerabilities.filter((v) => v.package_name === name))
const checkedSummary = (changes) => ({
  project_score: 0, project_label: 'Low', total_packages: 0, vulnerable_packages: 0, critical_issues: 0, signals_checked: true,
  malware_packages: 0, incomplete_packages: 0, unchecked_count: 0, skipped_for_time_count: 0, unavailable_count: 0, partial_count: 0, ...changes,
})
const flag = (signal_id, category, points, reason) => ({ signal_id, category, points, reason })
function complete(pkg) { // the same real package, with its checks finished
  return { ...pkg, incomplete: false, incomplete_reasons: [], registry_status: 'complete', malware_checked: true }
}

// 1. MALWARE: the real flatmap-stream report next to the real lodash, all checks finished.
function malwareScan() {
  const flatmap = complete(samplePackage('flatmap-stream'))
  return {
    packages: [flatmap, samplePackage('lodash')], vulnerabilities: [...sampleVulnerabilities('flatmap-stream'), ...sampleVulnerabilities('lodash')],
    fixes: copy(REAL_SAMPLE.fixes), project_name: 'malware-demo',
    summary: checkedSummary({ project_score: 100, project_label: 'Critical', total_packages: 2, vulnerable_packages: 2, critical_issues: 2, malware_packages: 1 }),
  }
}

// 2. INCOMPLETE: the real lodash and the real left-pad (registry unavailable), plus two made-up packages so every count shows.
function incompleteScan() {
  const leftPad = samplePackage('left-pad')
  const skipped = { ...leftPad, key: 'slow-one@1.0.0', name: 'slow-one', version: '1.0.0', registry_status: 'skipped', incomplete_reasons: ['The registry lookup ran out of time before this package, so health and install-script checks were not done.'] }
  const noMalwareCheck = { ...leftPad, key: 'unchecked-one@2.0.0', name: 'unchecked-one', version: '2.0.0', registry_status: 'complete', malware_checked: false, incomplete_reasons: ['The malware check could not be done, so a known malicious package would not show here.'] }
  return {
    packages: [samplePackage('lodash'), leftPad, skipped, noMalwareCheck], vulnerabilities: sampleVulnerabilities('lodash'), fixes: copy(REAL_SAMPLE.fixes.filter((f) => f.package_name === 'lodash')),
    project_name: 'incomplete-demo',
    summary: checkedSummary({ project_score: 57, project_label: 'Medium', total_packages: 4, vulnerable_packages: 1, critical_issues: 0, incomplete_packages: 3, unchecked_count: 1, unavailable_count: 1, skipped_for_time_count: 1 }),
  }
}

// 3. OLD PHASE 1 SCAN: the real lodash as the old API shows it (every new field empty, signals_checked false).
function oldScan() {
  const lodash = samplePackage('lodash')
  Object.assign(lodash, { flags: null, malicious: null, incomplete: null, incomplete_reasons: null, score_parts: null, malware_checked: null, registry_status: null })
  return {
    packages: [lodash], vulnerabilities: sampleVulnerabilities('lodash'), fixes: copy(REAL_SAMPLE.fixes.filter((f) => f.package_name === 'lodash')), project_name: 'old-phase-1-scan',
    summary: { project_score: 57, project_label: 'Medium', total_packages: 1, vulnerable_packages: 1, critical_issues: 0, signals_checked: false,
      malware_packages: null, incomplete_packages: null, unchecked_count: null, skipped_for_time_count: null, unavailable_count: null, partial_count: null },
  }
}

// 4. CLEAN AND COMPLETE: the real left-pad with its checks finished, and nothing found.
function cleanScan() {
  return {
    packages: [complete(samplePackage('left-pad'))], vulnerabilities: [], fixes: [], project_name: 'clean-demo',
    summary: checkedSummary({ total_packages: 1 }),
  }
}

// 5. HOSTILE TEXT: names, reasons and messages that try to become HTML, flip the text direction, hide, or never end.
const HTML_BAIT = '<img src=x onerror="window.__pwned=true"><script>window.__pwned=true</script>'
const HOSTILE = `evil${HTML_BAIT}\u202Eexe.txt\u200B\u200Bname`
function hostileScan() {
  const hostile = (name, changes) => ({ ...samplePackage('left-pad'), key: `${name}@1.0.0`, name, version: '1.0.0', registry_status: 'complete', incomplete: false, incomplete_reasons: [], introduced_via: [`${name}@1.0.0`], ...changes })
  return {
    project_name: `${HTML_BAIT}\u202Eproject`,
    packages: [
      hostile(HOSTILE, {
        score: 100, label: 'Critical', is_direct: true,
        malicious: { ids: ['MAL-2025-1', 'javascript:alert(1)', `MAL-${'9'.repeat(120)}`, '<b>x</b>'], summary: HTML_BAIT, urls: ['javascript:alert(1)'], message: `${HTML_BAIT} Remove it. ${'x'.repeat(300)}` },
        flags: [flag('install_script_dangerous', 'behaviour', 1, `${HTML_BAIT} downloads and runs a file. ${'y'.repeat(300)}`)],
        score_parts: [{ label: `${HTML_BAIT} part`, points: 100, detail: '\u202Edetail' }],
      }),
      hostile(`${LONG_NAME}-publisher`, { score: 5, label: 'Low', is_direct: false, introduced_via: [`${HOSTILE}@1.0.0`, `${LONG_NAME}-publisher@1.0.0`], flags: [flag('health_publisher_changed', 'health', 0.35, `Published by ${HTML_BAIT}; the previous version was published by \u202Eevil. Maintainers sometimes hand over a package, so check this is expected.`)] }),
      hostile('worth\u200Bone', { score: 12, label: 'Low', flags: [flag('health_low_downloads', 'health', 0.2, 'Only 3 downloads a week.'), flag('health_publisher_changed', 'health', 0.35, 'Published by a; the previous version was published by b.')] }),
    ],
    vulnerabilities: [], fixes: [],
    summary: checkedSummary({ project_score: 100, project_label: 'Critical', total_packages: 3, malware_packages: 1 }),
  }
}

// 6. ALL GROUPS: one package for each kind of alert, and enough "not fully checked" ones to need "Show more".
function allGroupsScan() {
  const base = samplePackage('left-pad')
  const make = (name, changes) => ({ ...base, key: `${name}@1.0.0`, name, version: '1.0.0', registry_status: 'complete', incomplete: false, incomplete_reasons: [], ...changes })
  const unchecked = Array.from({ length: 12 }, (_, index) => ({ ...base, key: `unchecked-${index}@1.0.0`, name: `unchecked-${index}`, version: '1.0.0' }))
  return {
    packages: [
      make('has-bad-install-script', { score: 20, label: 'Low', flags: [flag('install_script_dangerous', 'behaviour', 1, 'The install script downloads a file and runs it: curl | sh.')] }),
      make('lodahs', { score: 14, label: 'Low', flags: [flag('typosquat_lookalike_name', 'typosquat', 0.9, 'Looks like "lodash", a package with 50,000,000 downloads a week. It has 12.')] }),
      make('weakly-odd', { score: 5, label: 'Low', flags: [flag('health_abandoned', 'health', 0.15, 'No new release for 4 years and only 800 downloads a week.')] }),
      make('handed-over', { score: 5, label: 'Low', flags: [flag('health_publisher_changed', 'health', 0.35, 'Published by Sam; the previous version was published by Alex. Maintainers sometimes hand over a package, so check this is expected.')] }),
      make('handed-over-and-quiet', { score: 8, label: 'Low', flags: [flag('health_publisher_changed', 'health', 0.35, 'Published by Sam; the previous version was published by Alex.'), flag('health_low_downloads', 'health', 0.2, 'Only 40 downloads a week.')] }),
      ...unchecked,
    ],
    vulnerabilities: [], fixes: [], project_name: 'all-groups-demo',
    summary: checkedSummary({ project_score: 20, project_label: 'Low', total_packages: 17, incomplete_packages: 12, unavailable_count: 12 }),
  }
}


// ---------------------------------------------------------------- route graph states (Step 10)
const routePackage = (chain, changes = {}) => {
  const key = chain[chain.length - 1]
  const at = key.lastIndexOf('@')
  return {
    key, name: key.slice(0, at), version: key.slice(at + 1), is_direct: chain.length === 1, introduced_via: chain, score: 30, label: 'Medium',
    highest_cvss: 7.5, highest_epss: 0.1, vulnerability_count: 1, flags: [], malicious: null, incomplete: false, incomplete_reasons: [],
    score_parts: [], malware_checked: true, registry_status: 'complete', ...changes,
  }
}

// One simple vulnerability row for each package that says it is vulnerable, so the page is consistent with its own cards.
function withVulnerabilities(scan) {
  const vulnerabilities = scan.packages.filter((p) => p.vulnerability_count > 0).map((p, index) => ({
    id: `GHSA-demo-${index}`, aliases: [], cve_ids: [`CVE-2026-${1000 + index}`], package_key: p.key, package_name: p.name, package_version: p.version,
    summary: 'A made-up demo vulnerability', description: 'Made up for the layout check.', cvss_score: p.highest_cvss, cvss_vector: null, cvss_is_estimated: false,
    severity_label: p.highest_cvss >= 9 ? 'Critical' : p.highest_cvss >= 7 ? 'High' : 'Medium', epss_score: 0.01, fixed_version: null, is_direct: p.is_direct, introduced_via: p.introduced_via,
  }))
  return { ...scan, vulnerabilities }
}

// TWO VERSIONS of one package (debug 2.6.9 under express, debug 4.3.4 under mocha), a shared stretch, and a direct risky one.
function twoVersionsScan() {
  return withVulnerabilities({
    project_name: 'two-versions-demo', fixes: [], vulnerabilities: [],
    packages: [
      routePackage(['express@4.17.1'], { score: 20, label: 'Low', vulnerability_count: 0, highest_cvss: null, flags: [flag('health_abandoned', 'health', 0.15, 'No new release for 4 years and only 800 downloads a week.')] }),
      routePackage(['express@4.17.1', 'qs@6.5.2'], { score: 55, label: 'Medium', highest_cvss: 7.5 }),
      routePackage(['express@4.17.1', 'debug@2.6.9'], { score: 45, label: 'Medium', highest_cvss: 5.3 }),
      routePackage(['mocha@10.0.0', 'workerpool@6.2.1', 'debug@4.3.4'], { score: 40, label: 'Medium', highest_cvss: 5.3 }),
      routePackage(['mocha@10.0.0', 'minimatch@3.0.4'], { score: 65, label: 'High', highest_cvss: 7.5 }),
      routePackage(['mocha@10.0.0'], { score: 0, label: 'Low', vulnerability_count: 0, highest_cvss: null, incomplete: true, incomplete_reasons: ['The npm registry could not be reached, so health and install-script checks were not done.'] }),
      routePackage(['mocha@10.0.0', 'workerpool@6.2.1'], { score: 0, label: 'Low', vulnerability_count: 0, highest_cvss: null }),
    ],
    summary: checkedSummary({ project_score: 65, project_label: 'High', total_packages: 7, vulnerable_packages: 4, incomplete_packages: 1, unavailable_count: 1 }),
  })
}

// A BIG TREE: 500 packages. 20 direct ones, each with a chain of 6 nested packages, and 360 leaves hanging off those chains
// (routes up to 8 deep). Every package on a route is a real package in the list, as in a real scan. About 2 in 3 leaves are risky.
function bigScan() {
  const packages = []
  const clean = { score: 0, label: 'Low', vulnerability_count: 0, highest_cvss: null }
  for (let direct = 0; direct < 20; direct++) {
    packages.push(routePackage([`direct-${direct}@1.0.0`], clean))
    for (let level = 1; level <= 6; level++) {
      packages.push(routePackage([`direct-${direct}@1.0.0`, ...Array.from({ length: level }, (_, step) => `mid-${direct}-${step + 1}@1.0.0`)], clean))
    }
  }
  for (let index = 0; index < 360; index++) {
    const direct = index % 20
    const levels = index % 7 // 0 to 6 nested packages on the way
    const chain = [`direct-${direct}@1.0.0`, ...Array.from({ length: levels }, (_, step) => `mid-${direct}-${step + 1}@1.0.0`), `leaf-${index}@1.0.0`]
    const risky = index % 3 !== 0
    const score = (index * 7) % 100
    packages.push(routePackage(chain, {
      score, label: ['Low', 'Medium', 'High', 'Critical'][Math.min(3, Math.floor(score / 30))],
      vulnerability_count: risky ? 1 : 0, highest_cvss: risky ? 5 + (index % 5) : null,
    }))
  }
  return withVulnerabilities({
    project_name: 'big-tree-demo', fixes: [], vulnerabilities: [], packages,
    summary: checkedSummary({ project_score: 80, project_label: 'Critical', total_packages: packages.length, vulnerable_packages: packages.filter((p) => p.vulnerability_count).length }),
  })
}

// An OLDER scan with nested packages (no warning-sign data at all).
function oldNestedScan() {
  const old = (chain, changes) => ({ ...routePackage(chain, changes), flags: null, malicious: null, incomplete: null, incomplete_reasons: null, score_parts: null, malware_checked: null, registry_status: null })
  return {
    project_name: 'old-nested-scan', fixes: [], vulnerabilities: [],
    packages: [old(['express@4.17.1']), old(['express@4.17.1', 'qs@6.5.2'], { score: 55 }), old(['express@4.17.1', 'body-parser@1.19.0', 'qs@6.7.0'], { score: 50 }), old(['lodash@4.17.15'], { score: 57 })],
    summary: { project_score: 57, project_label: 'Medium', total_packages: 4, vulnerable_packages: 4, critical_issues: 0, signals_checked: false,
      malware_packages: null, incomplete_packages: null, unchecked_count: null, skipped_for_time_count: null, unavailable_count: null, partial_count: null },
  }
}

// Long tasks (the page freezing) are recorded from the very start of the page.
const recordLongTasks = (page) => page.addInitScript(() => {
  window.__longTasks = []
  new PerformanceObserver((list) => list.getEntries().forEach((entry) => window.__longTasks.push(entry.duration))).observe({ type: 'longtask', buffered: true })
})

const SLOWEST_OK_MS = 200 // nothing may block the page longer than this
// On the 500-package tree: no long freeze while loading, and selecting a route or "Show more" answers within the limit.
async function verifyRoutePerformance(page) {
  const problems = []
  await page.waitForTimeout(300)
  const loadFreeze = Math.max(0, ...(await page.evaluate(() => window.__longTasks)))
  if (loadFreeze > SLOWEST_OK_MS) problems.push(`the page froze for ${Math.round(loadFreeze)}ms while loading`)

  const timeAction = (selector, index) => page.evaluate(async ({ selector, index }) => {
    const element = document.querySelectorAll(selector)[index]
    const started = performance.now()
    element.click()
    await new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve)))
    return performance.now() - started
  }, { selector, index })

  const rowCount = await page.locator('.route-row').count()
  const select = await timeAction('.route-row', Math.min(3, rowCount - 1))
  if (select > SLOWEST_OK_MS) problems.push(`selecting a route took ${Math.round(select)}ms`)
  let slowestMore = 0
  for (let press = 0; press < 5; press++) {
    if ((await page.getByRole('button', { name: /^show \d+ more$/i }).last().count()) === 0) break
    const buttons = await page.locator('.route-more button').count()
    if (buttons === 0) break
    slowestMore = Math.max(slowestMore, await timeAction('.route-more button', 0))
  }
  if (slowestMore > SLOWEST_OK_MS) problems.push(`"Show more" took ${Math.round(slowestMore)}ms`)
  const nodes = await page.locator('.route-node').count()
  console.log(`      route tree: ${nodes} nodes drawn; load freeze ${Math.round(loadFreeze)}ms, select ${Math.round(select)}ms, slowest "Show more" ${Math.round(slowestMore)}ms`)
  return problems
}

// After the page loaded, make sure hostile text did not become anything live.
async function verifyNothingInjected(page) {
  const found = await page.evaluate(() => ({
    pwned: window.__pwned === true,
    injected: document.querySelectorAll('main img, main script, main b').length,
  }))
  const problems = []
  if (found.pwned) problems.push('hostile text RAN as code (window.__pwned was set)')
  if (found.injected > 0) problems.push(`hostile text became ${found.injected} real element(s)`)
  return problems
}

// A made-up history entry, for states that are hard to get from real scans.
function historyScan(id, changes) {
  return {
    id, project_name: 'tidy-project', source: 'package-lock.json', source_type: 'upload', created_at: '2026-12-10T09:30:00+00:00',
    status: 'completed', project_score: 12, project_label: 'Low', vulnerable_packages: 1, ...changes,
  }
}
const noScore = { project_score: null, project_label: null, vulnerable_packages: null }
const TRICKY_HISTORY = [
  historyScan(9101, { project_name: LONG_NAME, project_score: 100, project_label: 'Critical', vulnerable_packages: 12345 }),
  historyScan(9102, { project_name: longNames.source, source: longNames.source, source_type: 'github', status: 'failed', ...noScore }),
  historyScan(9103, { status: 'running', ...noScore }),
]

function mockHistory(page, scans, total = scans.length) {
  return page.route('**/api/scans?**', (route) => route.fulfill({ json: { scans, total } }))
}


// ---------------------------------------------------------------- trend chart states (Step 11)
const trendScan = (id, day, score, changes = {}) => historyScan(id, {
  project_name: 'shop', created_at: `2026-12-${String(day).padStart(2, '0')}T10:00:00+00:00`, project_score: score,
  project_label: score >= 80 ? 'Critical' : score >= 60 ? 'High' : score >= 30 ? 'Medium' : 'Low', vulnerable_packages: Math.round(score / 10),
  signals_checked: true, malware_packages: 0, incomplete_packages: 0, ...changes,
})
const NEWEST_FIRST = (scans) => [...scans].sort((a, b) => b.created_at.localeCompare(a.created_at) || b.id - a.id)
// ONE finished scan (plus a failed one): a score card, no chart.
const TREND_ONE = NEWEST_FIRST([trendScan(9301, 3, 62), historyScan(9302, { status: 'failed', ...noScore, project_name: 'broken-repo' })])
// SEVERAL scans of one project, getting better, and a second project with two scans.
const TREND_SEVERAL = NEWEST_FIRST([
  trendScan(9311, 1, 91), trendScan(9312, 4, 83), trendScan(9313, 7, 70), trendScan(9314, 10, 62), trendScan(9315, 13, 41), trendScan(9316, 16, 28),
  trendScan(9317, 5, 20, { project_name: 'blog' }), trendScan(9318, 12, 35, { project_name: 'blog' }),
])
// MIXED: two older scans (vulnerabilities only), one not fully checked, two fully checked, plus a failed and a running scan.
const TREND_MIXED = NEWEST_FIRST([
  trendScan(9321, 1, 57, { signals_checked: false, malware_packages: null, incomplete_packages: null }),
  trendScan(9322, 4, 57, { signals_checked: false, malware_packages: null, incomplete_packages: null }),
  trendScan(9323, 8, 62, { incomplete_packages: 3 }),
  trendScan(9324, 12, 100, { malware_packages: 1 }),
  trendScan(9325, 15, 34),
  historyScan(9326, { status: 'failed', ...noScore }),
  historyScan(9327, { status: 'running', ...noScore }),
])


// ---------------------------------------------------------------- compare with previous scan (Step 11)
const comparePackage = (name, version, changes = {}) => ({
  ...samplePackage('left-pad'), key: `${name}@${version}`, name, version, registry_status: 'complete', incomplete: false, incomplete_reasons: [],
  malware_checked: true, flags: [], malicious: null, introduced_via: [`${name}@${version}`], is_direct: true, score: 0, label: 'Low', ...changes,
})
const compareVuln = (name, version, id) => ({ ...sampleVulnerabilities('lodash')[0], id, aliases: [], cve_ids: [], package_key: `${name}@${version}`, package_name: name, package_version: version })
const compareSummary = (score, label, changes = {}) => checkedSummary({ project_score: score, project_label: label, total_packages: 5, vulnerable_packages: 2, ...changes })

// PREVIOUS scan of "shop": lodash 4.17.15 with 3 problems, a (stays), b (vulnerability later fixed), c (warning sign, later not checked), d (warning sign, later fixed).
function previousShop(changes = {}) {
  return {
    project_name: 'shop', completed_at: '2026-12-01T10:00:00+00:00', fixes: [],
    packages: [comparePackage('lodash', '4.17.15'), comparePackage('a', '1.0.0'), comparePackage('b', '1.0.0'),
      comparePackage('c', '1.0.0', { flags: [flag('health_abandoned', 'health', 0.15, 'No new release for 4 years.')] }),
      comparePackage('d', '1.0.0', { flags: [flag('health_low_downloads', 'health', 0.2, 'Only 3 downloads a week.')] })],
    vulnerabilities: [compareVuln('lodash', '4.17.15', 'GHSA-l1'), compareVuln('lodash', '4.17.15', 'GHSA-l2'), compareVuln('lodash', '4.17.15', 'GHSA-l3'),
      compareVuln('a', '1.0.0', 'GHSA-a1'), compareVuln('b', '1.0.0', 'GHSA-b1')],
    summary: compareSummary(57, 'Medium'), ...changes,
  }
}
// CURRENT scan: lodash upgraded, a unchanged, b fixed, c not fully checked this time, d fixed, and 13 new problems (to need "Show more").
function currentShop() {
  const extra = Array.from({ length: 13 }, (_, index) => comparePackage(`n${index}`, '1.0.0'))
  return {
    project_name: 'shop', completed_at: '2026-12-10T10:00:00+00:00', fixes: [],
    packages: [comparePackage('lodash', '4.17.21'), comparePackage('a', '1.0.0'), comparePackage('b', '1.0.0'),
      comparePackage('c', '1.0.0', { incomplete: true, registry_status: 'unavailable', incomplete_reasons: ['The registry could not be reached for this package.'] }),
      comparePackage('d', '1.0.0'), ...extra],
    vulnerabilities: [compareVuln('a', '1.0.0', 'GHSA-a1'), ...extra.map((pkg, index) => compareVuln(pkg.name, '1.0.0', `GHSA-n${index}`))],
    summary: compareSummary(62, 'High', { total_packages: 18, vulnerable_packages: 14, incomplete_packages: 1, unavailable_count: 1 }),
  }
}
const COMPARE_HISTORY = [
  trendScan(9401, 10, 62, { project_name: 'shop', incomplete_packages: 1 }),
  trendScan(9400, 1, 57, { project_name: 'shop' }),
]
async function mockCompare(page, { previous = previousShop(), history = COMPARE_HISTORY } = {}) {
  await mockHistory(page, history)
  await mockFinishedScan(page, 9400, previous)
  await mockFinishedScan(page, 9401, currentShop())
}
const openCompare = async (page) => { await page.getByRole('button', { name: /compare with previous scan/i }).click(); await page.getByRole('heading', { name: /compared with the scan of/i }).waitFor() }


// ---------------------------------------------------------------- PDF download (Step 12)
const FAKE_PDF = { status: 200, headers: { 'content-type': 'application/pdf', 'content-disposition': 'attachment; filename="report-shop-9401.pdf"' }, body: Buffer.from('%PDF-1.4\n% a made-up file for the audit\n%%EOF') }
const PDF_ERROR = { status: 409, contentType: 'application/json', body: JSON.stringify({ detail: 'This scan has not finished, so there is no report yet.' }) }
const mockPdf = (page, answer) => page.route('**/api/scan/*/report.pdf', (route) => route.fulfill(answer))
const clickDownload = (page) => page.getByRole('button', { name: /download pdf report/i }).first().click()

// The chart draws its line over about a second and a half; wait so the photo shows the finished chart.
const settleChart = (page) => page.waitForTimeout(2000)

const PAGES = [
  { name: 'not-found', path: '/no-such-page', needsLogin: false },
  { name: 'login', path: '/login', needsLogin: false },
  {
    name: 'login-errors', path: '/login', needsLogin: false,
    prepare: async (page) => { await page.getByRole('button', { name: /sign in/i }).click() },
  },
  { name: 'register', path: '/register', needsLogin: false },
  {
    name: 'register-errors', path: '/register', needsLogin: false,
    prepare: async (page) => { await page.getByRole('button', { name: /create|register|sign up/i }).click() },
  },

  { name: 'new-scan', path: '/', needsLogin: true },
  {
    // The navbar menu opened (only exists once the hamburger has been built).
    name: 'new-scan-menu-open', path: '/', needsLogin: true,
    prepare: async (page) => {
      const toggle = page.locator('.ui-navbar [aria-expanded]').first()
      if ((await toggle.count()) === 0 || !(await toggle.isVisible())) return 'skip'
      await toggle.click()
    },
  },
  {
    name: 'new-scan-file-chosen', path: '/', needsLogin: true,
    prepare: async (page) => { await page.setInputFiles('input[type=file]', SAMPLE_PACKAGE_JSON) },
  },
  {
    name: 'new-scan-file-error', path: '/', needsLogin: true,
    prepare: async (page) => { await page.setInputFiles('input[type=file]', wrongFile) },
  },
  {
    name: 'new-scan-url-error', path: '/', needsLogin: true,
    prepare: async (page) => {
      await page.fill('#github-url', 'https://example.com/not-github-with-a-very-long-address/that/keeps/going/and/going')
      await page.getByRole('button', { name: /scan project/i }).click()
    },
  },
  {
    name: 'new-scan-scanning', path: '/', needsLogin: true,
    prepare: async (page) => {
      const url = 'https://github.com/some-organisation/a-repository-with-quite-a-long-name'
      await mockRunningScan(page, url)
      await page.fill('#github-url', url)
      await page.getByRole('button', { name: /scan project/i }).click()
      await page.getByText('Scanning your project').waitFor()
    },
  },

  // ---- Results pages.
  { name: 'results', path: ({ scanId }) => `/scan/${scanId}`, needsLogin: true, needsRealScan: true },
  {
    name: 'results-expanded', path: ({ scanId }) => `/scan/${scanId}`, needsLogin: true, needsRealScan: true,
    prepare: async (page) => {
      const row = page.locator('main [aria-expanded="false"]').first()
      if ((await row.count()) === 0) return 'skip'
      await row.click()
    },
  },
  {
    name: 'results-show-more', path: ({ scanId }) => `/scan/${scanId}`, needsLogin: true, needsRealScan: true,
    // The results page has several "Show N more" buttons now (routes, alerts, compare), so this one is the vulnerability table's.
    prepare: async (page) => { await page.locator('.vuln-more').getByRole('button', { name: /show \d+ more/i }).click() },
  },
  {
    name: 'results-scanning', path: '/scan/9001', needsLogin: true,
    beforeGoto: (page) => mockRunningScan(page, 'package.json'),
  },
  { name: 'results-error', path: '/scan/987654321', needsLogin: true },
  {
    name: 'results-failed', path: '/scan/9003', needsLogin: true,
    beforeGoto: (page) => page.route('**/api/scan/9003', (route) => route.fulfill({
      json: { id: 9003, status: 'failed', source: 'package.json', error_message: 'No package.json or package-lock.json was found in the repository.' },
    })),
  },
  { name: 'results-empty', path: '/scan/9004', needsLogin: true, beforeGoto: (page) => mockFinishedScan(page, 9004, {}) },
  {
    name: 'results-long-names', path: '/scan/9005', needsLogin: true,
    beforeGoto: (page) => mockFinishedScan(page, 9005, longNames),
    prepare: async (page) => { await page.locator('main [aria-expanded="false"]').first().click() },
  },

  // ---- Part 2 results states (see the functions above). Each is a full finished scan answered by the browser, not the server.
  { name: 'results-malware', path: '/scan/9101', needsLogin: true, beforeGoto: (page) => mockFinishedScan(page, 9101, malwareScan()) },
  { name: 'results-incomplete', path: '/scan/9102', needsLogin: true, beforeGoto: (page) => mockFinishedScan(page, 9102, incompleteScan()) },
  { name: 'results-old-phase1', path: '/scan/9103', needsLogin: true, beforeGoto: (page) => mockFinishedScan(page, 9103, oldScan()) },
  { name: 'results-clean-complete', path: '/scan/9104', needsLogin: true, beforeGoto: (page) => mockFinishedScan(page, 9104, cleanScan()) },
  {
    name: 'results-hostile-text', path: '/scan/9105', needsLogin: true, beforeGoto: (page) => mockFinishedScan(page, 9105, hostileScan()),
    prepare: async (page) => {
      for (const button of await page.locator('.alert-toggle').all()) await button.click()
    },
    verify: verifyNothingInjected,
  },
  { name: 'results-real-sample', path: '/scan/9106', needsLogin: true, beforeGoto: (page) => mockFinishedScan(page, 9106, copy(REAL_SAMPLE)) },
  {
    name: 'results-alerts-all-groups', path: '/scan/9107', needsLogin: true, beforeGoto: (page) => mockFinishedScan(page, 9107, allGroupsScan()),
  },
  {
    // Everything opened: a row's breakdown and every "What this means" note.
    name: 'results-alerts-opened', path: '/scan/9102', needsLogin: true, beforeGoto: (page) => mockFinishedScan(page, 9102, incompleteScan()),
    prepare: async (page) => {
      for (const button of await page.locator('.what-this-means-button').all()) await button.click()
      for (const button of await page.locator('.alert-toggle').all()) await button.click()
    },
  },
  {
    name: 'results-vulnerability-breakdown', path: '/scan/9101', needsLogin: true, beforeGoto: (page) => mockFinishedScan(page, 9101, malwareScan()),
    prepare: async (page) => { await page.locator('.vuln-toggle').first().click() },
  },

  // ---- Route graph states (Step 10)
  { name: 'results-routes-two-versions', path: '/scan/9201', needsLogin: true, beforeGoto: (page) => mockFinishedScan(page, 9201, twoVersionsScan()) },
  {
    name: 'results-routes-500', path: '/scan/9202', needsLogin: true,
    beforeGoto: async (page) => { await recordLongTasks(page); await mockFinishedScan(page, 9202, bigScan()) },
    prepare: async (page) => { await page.locator('.route-row').first().click() },
    verify: verifyRoutePerformance,
  },
  { name: 'results-routes-old-nested', path: '/scan/9203', needsLogin: true, beforeGoto: (page) => mockFinishedScan(page, 9203, oldNestedScan()) },
  {
    name: 'results-routes-selected', path: '/scan/9201', needsLogin: true, beforeGoto: (page) => mockFinishedScan(page, 9201, twoVersionsScan()),
    prepare: async (page) => { await page.getByRole('button', { name: /debug@4\.3\.4/ }).first().click() },
  },
  {
    name: 'results-loading', path: '/scan/9002', needsLogin: true,
    // Never answer, so the page stays in its loading state.
    beforeGoto: (page) => page.route('**/api/scan/9002', () => {}),
  },

  // ---- History page.
  { name: 'history', path: '/history', needsLogin: true, needsRealScan: true },
  {
    name: 'history-confirm-delete', path: '/history', needsLogin: true, needsRealScan: true,
    prepare: async (page) => { await page.getByRole('button', { name: /^delete /i }).first().click() },
  },
  {
    name: 'history-long-names', path: '/history', needsLogin: true,
    beforeGoto: (page) => mockHistory(page, TRICKY_HISTORY, 45), // 45 in total, so "Show more" appears
  },



  // ---- PDF download (Step 12)
  {
    name: 'results-pdf-error', path: '/scan/9401', needsLogin: true,
    beforeGoto: async (page) => { await mockCompare(page); await mockPdf(page, PDF_ERROR) },
    prepare: async (page) => { await clickDownload(page); await page.getByRole('alert').filter({ hasText: /could not be made/i }).waitFor() },
  },
  {
    name: 'history-pdf-error', path: '/history', needsLogin: true,
    beforeGoto: async (page) => { await mockHistory(page, TREND_ONE); await mockPdf(page, PDF_ERROR) },
    prepare: async (page) => { await clickDownload(page); await page.getByRole('alert').filter({ hasText: /could not be made/i }).waitFor() },
  },

  // ---- Compare with previous scan (Step 11)
  { name: 'results-compare-closed', path: '/scan/9401', needsLogin: true, beforeGoto: (page) => mockCompare(page) },
  { name: 'results-compare-open', path: '/scan/9401', needsLogin: true, beforeGoto: (page) => mockCompare(page), prepare: openCompare },
  {
    name: 'results-compare-first-scan', path: '/scan/9401', needsLogin: true,
    beforeGoto: (page) => mockCompare(page, { history: [COMPARE_HISTORY[0]] }),
  },
  {
    name: 'results-compare-older-scan', path: '/scan/9401', needsLogin: true,
    beforeGoto: (page) => mockCompare(page, { previous: previousShop({ packages: previousShop().packages.map((pkg) => ({ ...pkg, flags: null, malicious: null, incomplete: null, registry_status: null, malware_checked: null })), summary: { ...compareSummary(57, 'Medium'), signals_checked: false, malware_packages: null, incomplete_packages: null } }) }),
    prepare: openCompare,
  },

  // ---- Trend chart states (Step 11)
  { name: 'history-trend-one', path: '/history', needsLogin: true, beforeGoto: (page) => mockHistory(page, TREND_ONE), prepare: settleChart },
  { name: 'history-trend-several', path: '/history', needsLogin: true, beforeGoto: (page) => mockHistory(page, TREND_SEVERAL), prepare: settleChart },
  { name: 'history-trend-mixed', path: '/history', needsLogin: true, beforeGoto: (page) => mockHistory(page, TREND_MIXED), prepare: settleChart },
  {
    name: 'history-trend-table-open', path: '/history', needsLogin: true, beforeGoto: (page) => mockHistory(page, TREND_MIXED),
    prepare: async (page) => { await settleChart(page); await page.getByRole('button', { name: /show the scores as a table/i }).click() },
  },
  { name: 'history-empty', path: '/history', needsLogin: true, beforeGoto: (page) => mockHistory(page, []) },
  {
    name: 'history-error', path: '/history', needsLogin: true,
    beforeGoto: (page) => page.route('**/api/scans?**', (route) => route.fulfill({ status: 500, json: { detail: 'Something went wrong.' } })),
  },
  {
    name: 'history-loading', path: '/history', needsLogin: true,
    beforeGoto: (page) => page.route('**/api/scans?**', () => {}),
  },
]

// ---------------------------------------------------------------- command line

function readOption(name) {
  const arg = process.argv.find((a) => a.startsWith(`--${name}=`))
  return arg ? arg.split('=')[1].split(',').filter(Boolean) : []
}
const onlyPrefixes = readOption('only')
const skipPrefixes = readOption('skip')
const widthFilter = readOption('widths').map(Number)

const startsWithAny = (text, prefixes) => prefixes.some((p) => text.startsWith(p))
const pagesToRun = PAGES.filter((p) =>
  (onlyPrefixes.length === 0 || startsWithAny(p.name, onlyPrefixes)) && !startsWithAny(p.name, skipPrefixes))
const zoomPercent = Number(readOption('zoom')[0] || 100)
const isZoomed = zoomPercent !== 100
const zoom = zoomPercent / 100

const isKeyboardCheck = process.argv.includes('--keyboard')
// The keyboard check needs only one phone (menu and cards) and one laptop (navbar row and tables).
const KEYBOARD_VIEWPORTS = [{ width: 375, height: 667 }, { width: 1280, height: 800 }]

// Each entry: the page size in CSS pixels, plus the label used in file names.
const viewportsToRun = (isKeyboardCheck ? KEYBOARD_VIEWPORTS : isZoomed ? LAPTOPS : VIEWPORTS)
  .filter((v) => widthFilter.length === 0 || widthFilter.includes(v.width))
  .map((v) => ({
    width: Math.round(v.width / zoom),
    height: Math.round(v.height / zoom),
    label: isZoomed ? `${v.width}-zoom${zoomPercent}` : `${v.width}`,
  }))

// ---------------------------------------------------------------- the checks
// This function runs INSIDE the browser page, so it can only use browser APIs.

function inspectLayout({ minTapSize, minMobileFont, touchMaxWidth, mobileMaxWidth }) {
  const viewWidth = window.innerWidth

  // A short, readable name for an element: tag#id.class "first words of its text"
  function describe(el) {
    const id = el.id ? `#${el.id}` : ''
    const cls = typeof el.className === 'string' && el.className.trim()
      ? `.${el.className.trim().split(/\s+/).slice(0, 2).join('.')}` : ''
    const text = (el.textContent || '').trim().replace(/\s+/g, ' ').slice(0, 30)
    return `${el.tagName.toLowerCase()}${id}${cls}${text ? ` "${text}"` : ''}`
  }

  function isVisible(el) {
    const style = getComputedStyle(el)
    const box = el.getBoundingClientRect()
    return style.display !== 'none' && style.visibility !== 'hidden' && box.width > 1 && box.height > 1
  }

  // An element sticking out is fine if a parent clips it or scrolls it by itself
  // (for example a table inside its own scroll box).
  function isContainedByScroller(el) {
    for (let parent = el.parentElement; parent && parent !== document.body; parent = parent.parentElement) {
      const overflowX = getComputedStyle(parent).overflowX
      if (['auto', 'scroll', 'hidden', 'clip'].includes(overflowX)) return true
    }
    return false
  }

  const everything = [...document.body.querySelectorAll('*')].filter(isVisible)

  // 1. Does the whole page scroll sideways?
  const pageOverflowPx = document.documentElement.scrollWidth - viewWidth

  // 2. Which elements are wider than the screen (or poke out of it)?
  const tooWide = everything
    .filter((el) => {
      const box = el.getBoundingClientRect()
      return (box.right > viewWidth + 1 || box.left < -1) && !isContainedByScroller(el)
    })
    .slice(0, 6)
    .map((el) => `${describe(el)} (${Math.round(el.getBoundingClientRect().left)}→${Math.round(el.getBoundingClientRect().right)})`)

  // 3. Touch targets smaller than 44x44 (only checked on touch-sized screens).
  // Links that sit inside a sentence are exempt, as in the accessibility guidelines.
  const interactive = 'a[href], button, input:not([type=hidden]), select, textarea, [role=button], summary'
  const smallTargets = viewWidth > touchMaxWidth ? [] : everything
    .filter((el) => el.matches(interactive))
    .filter((el) => !(el.tagName === 'A' && getComputedStyle(el).display === 'inline'))
    .filter((el) => {
      // A hidden file input is "clicked" through its label, so judge the label instead.
      if (el.type === 'file') return false
      const box = el.getBoundingClientRect()
      return box.width < minTapSize - 0.5 || box.height < minTapSize - 0.5
    })
    .slice(0, 8)
    .map((el) => {
      const box = el.getBoundingClientRect()
      return `${describe(el)} ${Math.round(box.width)}x${Math.round(box.height)}`
    })

  // 4. Text too small on phones (inputs under 16px make iOS zoom the page).
  const smallInputText = viewWidth > mobileMaxWidth ? [] : everything
    .filter((el) => el.matches('input:not([type=hidden]):not([type=file]), select, textarea'))
    .filter((el) => parseFloat(getComputedStyle(el).fontSize) < minMobileFont)
    .map((el) => `${describe(el)} ${getComputedStyle(el).fontSize}`)
  const bodyFontPx = parseFloat(getComputedStyle(document.body).fontSize)

  return { pageOverflowPx, tooWide, smallTargets, smallInputText, bodyFontPx, viewWidth }
}

// ---------------------------------------------------------------- keyboard only (--keyboard)

// Runs inside the browser: number every control the user can see, so we can tick each one off.
function markControls() {
  const selector = 'a[href], button:not([disabled]), input:not([type=hidden]):not([disabled]), select, textarea'
  const controls = [...document.querySelectorAll(selector)].filter((el) => {
    const box = el.getBoundingClientRect()
    return el.tabIndex >= 0 && getComputedStyle(el).visibility !== 'hidden' && box.width > 0 && box.height > 0
  })
  controls.forEach((el, index) => { el.dataset.keyboard = index })
  return controls.map((el) => el.getAttribute('aria-label') || el.textContent.trim().slice(0, 30) || el.id || el.type)
}

// Runs inside the browser: which numbered control has the keyboard now, and can you see that it does?
function focusedControl() {
  const el = document.activeElement
  if (!el || el.dataset.keyboard === undefined) return null
  const hasRing = (node) => getComputedStyle(node).outlineStyle !== 'none' && parseFloat(getComputedStyle(node).outlineWidth) > 0
  // The file input is invisible, so the drop zone around it shows the ring.
  return { index: Number(el.dataset.keyboard), hasRing: hasRing(el) || (el.type === 'file' && hasRing(el.parentElement)) }
}

// Press Tab over and over and see which controls are reached.
async function checkTabbing(page) {
  const names = await page.evaluate(markControls)
  const reached = new Set()
  const withoutRing = new Set()
  for (let press = 0; press < names.length * 2 + 5 && reached.size < names.length; press++) {
    await page.keyboard.press('Tab')
    const focus = await page.evaluate(focusedControl)
    if (!focus) continue
    reached.add(focus.index)
    if (!focus.hasRing) withoutRing.add(focus.index)
  }
  return [
    ...names.filter((_, index) => !reached.has(index)).map((name) => `Tab never reaches: ${name}`),
    ...[...withoutRing].map((index) => `no visible focus ring: ${names[index]}`),
  ]
}

// The name of the control the keyboard is on. Nothing focused (the page body) has no name: its text is the whole page.
const focusedName = (page) =>
  page.evaluate(() => (document.activeElement === document.body ? '' : document.activeElement.getAttribute('aria-label') || document.activeElement.textContent.trim()))

async function tabTo(page, pattern) {
  for (let press = 0; press < 120; press++) { // a long list has many stops before the button below it
    if (pattern.test(await focusedName(page))) return
    await page.keyboard.press('Tab')
  }
  throw new Error(`Tab never reached ${pattern}`)
}

// The whole History job without a mouse, on made-up scans so nothing real is deleted.
async function checkHistoryByKeyboard(context) {
  const page = await context.newPage()
  const problems = []
  const expect = async (step, pattern) => {
    await page.waitForTimeout(200)
    const name = await focusedName(page)
    if (!pattern.test(name)) problems.push(`${step}: the keyboard is on "${name}"`)
  }
  const scans = [historyScan(9101, {}), historyScan(9102, {}), historyScan(9103, {})]
  try {
    await page.route('**/api/scans?**', (route) => {
      const isFirstPage = new URL(route.request().url()).searchParams.get('offset') === '0'
      return route.fulfill({ json: { scans: isFirstPage ? scans.slice(0, 2) : scans.slice(2), total: isFirstPage ? 3 : 2 } })
    })
    await page.route('**/api/scan/910*', (route) => (route.request().method() === 'DELETE'
      ? route.fulfill({ status: 204 })
      : route.fulfill({ json: { id: 9102, status: 'failed', source: 'package.json', error_message: 'Made-up scan.' } })))

    await page.goto(`${APP_URL}/`)
    await page.getByRole('link', { name: 'Home' }).waitFor()
    if (page.viewportSize().width < 768) {
      await tabTo(page, /^Open menu$/)
      await page.keyboard.press('Enter')
    }
    await tabTo(page, /^History$/)
    await page.keyboard.press('Enter')
    await page.locator('.history-row').first().waitFor()

    await tabTo(page, /^Delete tidy/)
    await page.keyboard.press('Enter')
    await expect('asking to delete', /^Cancel$/)
    await page.keyboard.press('Escape')
    await expect('after Escape', /^Delete tidy/)
    await page.keyboard.press('Enter')
    await page.keyboard.press('Shift+Tab') // from Cancel back to "Delete"
    await page.keyboard.press('Enter')
    await expect('after deleting', /^View /)

    await tabTo(page, /^Show more$/)
    await page.keyboard.press('Enter')
    await expect('after "Show more"', /^View /)
    await page.keyboard.press('Enter')
    await page.waitForURL(/\/scan\/9103$/, { timeout: 5000 })
  } catch (error) {
    problems.push(error.message.split('\n')[0])
  } finally {
    await page.close()
  }
  return problems
}


// The Alerts job without a mouse, on the made-up "incomplete" scan: open a "What this means" note, open a package's
// breakdown, and use "Show more", each with Enter or Space, checking where the keyboard ends up.
async function checkAlertsByKeyboard(context) {
  const page = await context.newPage()
  const problems = []
  try {
    await page.route('**/api/scan/9108', (route) => route.fulfill({ json: { id: 9108, status: 'completed', warning: null, source: 'package-lock.json', completed_at: '2026-12-10T09:30:00+00:00', ...allGroupsScan() } }))
    await page.goto(`${APP_URL}/scan/9108`)
    await page.locator('.what-this-means-button').first().waitFor()

    await tabTo(page, /^What this means$/)
    await page.keyboard.press('Enter')
    if ((await page.locator('.what-this-means-button').first().getAttribute('aria-expanded')) !== 'true') problems.push('Enter did not open "What this means"')
    if ((await page.locator('.what-this-means-note').count()) !== 1) problems.push('the "What this means" note did not appear')
    await page.keyboard.press('Space')
    if ((await page.locator('.what-this-means-note').count()) !== 0) problems.push('Space did not close "What this means"')

    await tabTo(page, /^has-bad-install-script@1\.0\.0$/)
    await page.keyboard.press('Space')
    if ((await page.locator('.alert-details').count()) !== 1) problems.push('Space did not open the package breakdown')
    if (!(await page.getByText('How the score was built').first().isVisible())) problems.push('the breakdown is not visible')
    await page.keyboard.press('Enter')
    if ((await page.locator('.alert-details').count()) !== 0) problems.push('Enter did not close the package breakdown')

    await tabTo(page, /^Show 2 more$/)
    await page.keyboard.press('Enter')
    if ((await page.locator('.alert-group--unchecked .alert-item').count()) !== 12) problems.push('"Show more" did not add the last packages')
  } catch (error) {
    problems.push(error.message.split('\n')[0])
  } finally {
    await page.close()
  }
  return problems
}


// The Routes job without a mouse, on the made-up two-versions scan and the 500-package tree.
async function checkRoutesByKeyboard(context) {
  const page = await context.newPage()
  const problems = []
  try {
    await mockFinishedScan(page, 9204, twoVersionsScan())
    await mockFinishedScan(page, 9205, bigScan())
    await page.goto(`${APP_URL}/scan/9204`)
    await page.locator('.route-row').first().waitFor()
    await tabTo(page, /debug@4\.3\.4/)
    await page.keyboard.press('Enter')
    if ((await page.locator('.route-row[aria-pressed="true"]').count()) !== 1) problems.push('Enter did not select the route')
    const status = await page.locator('.route-section [role=status]').first().textContent()
    if (!/Route: .*mocha@10\.0\.0.*workerpool@6\.2\.1.*debug@4\.3\.4/.test(status)) problems.push(`the route text is wrong: ${status}`)
    // Space selects too: move to the next row and press Space, and the selection must move with it.
    await page.keyboard.press('Tab')
    await page.keyboard.press('Space')
    const selected = await page.locator('.route-row[aria-pressed="true"]').all()
    if (selected.length !== 1) problems.push(`Space left ${selected.length} rows selected (should be exactly 1)`)
    else if (await selected[0].evaluate((row) => row !== document.activeElement)) problems.push('Space did not select the row the keyboard is on')
    if (!(await page.locator('.route-row:focus-visible').count())) problems.push('the focused route row has no visible focus state')

    await page.goto(`${APP_URL}/scan/9205`)
    await page.locator('.route-row').first().waitFor()
    const before = await page.locator('.route-row').count()
    await tabTo(page, /^Show 10 more$/)
    await page.keyboard.press('Enter')
    await page.waitForTimeout(200)
    const after = await page.locator('.route-row').count()
    if (after <= before) problems.push('"Show more" did not add rows')
    const onRow = await page.evaluate(() => document.activeElement.classList.contains('route-row'))
    if (!onRow) problems.push('after "Show more" the keyboard is not on a route row')

    // No keyboard trap: Tab keeps moving through the page, and eventually leaves it (back to the browser's own controls).
    let leftThePage = false
    for (let press = 0; press < 400 && !leftThePage; press++) {
      await page.keyboard.press('Tab')
      leftThePage = await page.evaluate(() => document.activeElement === document.body)
    }
    if (!leftThePage) problems.push('keyboard trap: Tab never left the page')
  } catch (error) {
    problems.push(error.message.split('\n')[0])
  } finally {
    await page.close()
  }
  return problems
}


// Step 11 by keyboard: the project picker, the chart (arrow keys), the table toggle, then Compare and "Show more".
async function checkTrendAndCompareByKeyboard(context) {
  const page = await context.newPage()
  const problems = []
  const tabToWhere = async (test, label) => {
    for (let press = 0; press < 150; press++) {
      if (await page.evaluate(test)) return
      await page.keyboard.press('Tab')
    }
    throw new Error(`Tab never reached ${label}`)
  }
  try {
    await mockHistory(page, TREND_SEVERAL)
    await page.goto(`${APP_URL}/history`)
    await page.locator('#trend-project').waitFor()
    await page.waitForTimeout(1800)
    await tabToWhere(() => document.activeElement.id === 'trend-project', 'the project picker')
    await page.keyboard.type('b') // typing the first letter picks "blog" (on a Mac, ArrowDown only opens the list)
    await page.waitForTimeout(300)
    if ((await page.locator('#trend-project').inputValue()) !== 'blog') problems.push('typing a letter did not change the project')
    if (!(await page.locator('.trend-chart').count())) problems.push('no chart after changing the project')
    if (!(await page.getByText('Scans are grouped by project name. Two different projects with the same name are shown together.').count())) problems.push('the grouping note is missing')
    await tabToWhere(() => !!document.activeElement.closest('.trend-chart'), 'the chart')
    await page.keyboard.press('ArrowRight')
    await page.waitForTimeout(300)
    if (!(await page.locator('.trend-tooltip').count())) problems.push('the arrow keys did not show a point of the chart')
    await tabToWhere(() => document.activeElement.classList.contains('trend-table-toggle'), 'the table button')
    await page.keyboard.press('Enter')
    if ((await page.locator('.trend-table tbody tr').count()) !== 2) problems.push('Enter on the table button did not show the 2 rows')
    if ((await page.locator('.trend-table-toggle').getAttribute('aria-expanded')) !== 'true') problems.push('aria-expanded is not true')
    if (!(await page.evaluate(() => document.activeElement.classList.contains('trend-table-toggle')))) problems.push('the keyboard left the table button')

    await mockCompare(page)
    await page.goto(`${APP_URL}/scan/9401`)
    await page.getByRole('button', { name: /compare with previous scan/i }).waitFor()
    await tabToWhere(() => document.activeElement !== document.body && /compare with previous scan/i.test(document.activeElement.textContent), 'the Compare button')
    await page.keyboard.press('Enter')
    await page.getByRole('heading', { name: /compared with the scan of/i }).waitFor()
    if (!(await page.evaluate(() => document.activeElement.tagName === 'H3'))) problems.push('after Compare the keyboard is not on the result heading')
    const before = await page.locator('.compare-group', { hasText: 'New (13)' }).locator('.compare-item').count()
    await tabToWhere(() => document.activeElement !== document.body && /^Show 3 more$/.test(document.activeElement.textContent.trim()), 'Show more')
    await page.keyboard.press('Enter')
    await page.waitForTimeout(200)
    const after = await page.locator('.compare-group', { hasText: 'New (13)' }).locator('.compare-item').count()
    if (after <= before) problems.push('"Show more" did not add items')
    if (await page.evaluate(() => document.activeElement === document.body)) problems.push('after "Show more" the keyboard fell back to the top of the page')
    await tabToWhere(() => document.activeElement !== document.body && /Close the comparison/.test(document.activeElement.textContent), 'Close the comparison')
    await page.keyboard.press('Enter')
    if (!(await page.getByRole('button', { name: /compare with previous scan/i }).count())) problems.push('closing the comparison did not bring the button back')
  } catch (error) {
    problems.push(`${error.message.split('\n')[0]} (script line ${(error.stack.match(/responsive-check\.mjs:(\d+)/) ?? [])[1]})`)
  } finally {
    await page.close()
  }
  return problems
}


// Step 12 by keyboard: Tab to the download button, Enter downloads, a slow answer shows the busy state, an error is readable.
async function checkDownloadByKeyboard(context) {
  const page = await context.newPage()
  const problems = []
  const onDownloadButton = () => document.activeElement !== document.body && /download pdf report|preparing the pdf/i.test(document.activeElement.textContent)
  try {
    await mockCompare(page)
    await mockPdf(page, FAKE_PDF)
    await page.goto(`${APP_URL}/scan/9401`)
    await page.getByRole('button', { name: /download pdf report/i }).waitFor()
    for (let press = 0; press < 40 && !(await page.evaluate(onDownloadButton)); press++) await page.keyboard.press('Tab')
    if (!(await page.evaluate(onDownloadButton))) throw new Error('Tab never reached the download button')
    const downloading = page.waitForEvent('download', { timeout: 8000 })
    await page.keyboard.press('Enter')
    const file = await downloading
    if (file.suggestedFilename() !== 'report-shop-9401.pdf') problems.push(`the saved file is called ${file.suggestedFilename()}`)
    await page.waitForTimeout(400)
    if (!(await page.evaluate(onDownloadButton))) problems.push('after the download the keyboard is no longer on the button')

    // a slow answer: the button says it is busy, and a second Enter does not start a second download
    let requests = 0
    await page.unroute('**/api/scan/*/report.pdf')
    await page.route('**/api/scan/*/report.pdf', async (route) => { requests += 1; await new Promise((resolve) => setTimeout(resolve, 1200)); await route.fulfill(FAKE_PDF) })
    await page.keyboard.press('Enter')
    await page.waitForTimeout(300)
    const busy = await page.getByRole('button', { name: /preparing the pdf/i }).first().getAttribute('aria-busy')
    if (busy !== 'true') problems.push('the button does not show that it is busy')
    await page.keyboard.press('Enter')
    await page.waitForTimeout(1600)
    if (requests !== 1) problems.push(`${requests} downloads were started (should be 1)`)

    // an error: a readable message, and the button works again
    await page.unroute('**/api/scan/*/report.pdf')
    await mockPdf(page, PDF_ERROR)
    await page.getByRole('button', { name: /download pdf report/i }).first().focus()
    await page.keyboard.press('Space')
    await page.getByRole('alert').filter({ hasText: /could not be made.*not finished/i }).waitFor({ timeout: 5000 })
    if (!(await page.getByRole('button', { name: /download pdf report/i }).first().isEnabled())) problems.push('the button stays disabled after an error')
  } catch (error) {
    problems.push(`${error.message.split('\n')[0]} (script line ${(error.stack.match(/responsive-check\.mjs:(\d+)/) ?? [])[1]})`)
  } finally {
    await page.close()
  }
  return problems
}

// ---------------------------------------------------------------- helpers

async function logIn(page) {
  await page.goto(`${APP_URL}/login`)
  await page.fill('#email', TEST_EMAIL)
  await page.fill('#password', TEST_PASSWORD)
  await page.getByRole('button', { name: /sign in/i }).click()
  await page.waitForURL((url) => url.pathname === '/', { timeout: 15000 })
}

// Make sure the test user exists (ignored if it already does).
async function ensureTestUser(browser) {
  const context = await browser.newContext()
  await context.request.post(`${APP_URL}/api/auth/register`, {
    data: { name: TEST_NAME, email: TEST_EMAIL, password: TEST_PASSWORD },
  })
  await context.close()
}

// Run one real scan of the sample project so the Results pages have real data.
async function createRealScan(browser) {
  const context = await browser.newContext({ viewport: { width: 1280, height: 800 } })
  const page = await context.newPage()
  await logIn(page)
  await page.setInputFiles('input[type=file]', SAMPLE_PACKAGE_JSON)
  await page.getByRole('button', { name: /scan project/i }).click()
  await page.waitForURL(/\/scan\/\d+/, { timeout: 120000 })
  const scanId = page.url().split('/scan/')[1]
  await context.close()
  return scanId
}

// ---------------------------------------------------------------- main

async function checkOnePage({ context, pageDef, viewport, scanId }) {
  const page = await context.newPage()
  const result = { page: pageDef.name, screen: viewport.label, width: viewport.width, height: viewport.height, problems: [] }
  try {
    if (pageDef.beforeGoto) await pageDef.beforeGoto(page)
    const target = typeof pageDef.path === 'function' ? pageDef.path({ scanId }) : pageDef.path
    await page.goto(`${APP_URL}${target}`)
    await page.waitForLoadState('networkidle', { timeout: 5000 }).catch(() => {}) // some pages never go quiet
    if (pageDef.prepare && (await pageDef.prepare(page)) === 'skip') {
      result.skipped = true
      return result
    }
    await page.waitForTimeout(500) // let animations settle before the photo

    if (isKeyboardCheck) {
      result.problems.push(...(await checkTabbing(page)))
      return result
    }

    const found = await page.evaluate(inspectLayout, {
      minTapSize: MIN_TAP_SIZE, minMobileFont: MIN_MOBILE_FONT,
      touchMaxWidth: TOUCH_MAX_WIDTH, mobileMaxWidth: MOBILE_MAX_WIDTH,
    })
    if (found.pageOverflowPx > 0) result.problems.push(`PAGE SCROLLS SIDEWAYS by ${found.pageOverflowPx}px`)
    found.tooWide.forEach((t) => result.problems.push(`wider than screen: ${t}`))
    found.smallTargets.forEach((t) => result.problems.push(`tap target under 44px: ${t}`))
    found.smallInputText.forEach((t) => result.problems.push(`input text under 16px: ${t}`))
    if (viewport.width <= MOBILE_MAX_WIDTH && found.bodyFontPx < MIN_MOBILE_FONT) {
      result.problems.push(`body text is ${found.bodyFontPx}px (should be at least 16px on phones)`)
    }

    await page.screenshot({ path: path.join(SCREENSHOT_DIR, `${pageDef.name}-${viewport.label}.png`), fullPage: true })
    if (pageDef.verify) {
      // The page's own checks (they may click around), then the layout is looked at once more in its new state.
      result.problems.push(...(await pageDef.verify(page)))
      const again = await page.evaluate(inspectLayout, { minTapSize: MIN_TAP_SIZE, minMobileFont: MIN_MOBILE_FONT, touchMaxWidth: TOUCH_MAX_WIDTH, mobileMaxWidth: MOBILE_MAX_WIDTH })
      if (again.pageOverflowPx > 0) result.problems.push(`PAGE SCROLLS SIDEWAYS by ${again.pageOverflowPx}px (after the page's own clicks)`)
      again.tooWide.forEach((t) => result.problems.push(`wider than screen (after clicks): ${t}`))
      again.smallTargets.forEach((t) => result.problems.push(`tap target under 44px (after clicks): ${t}`))
    }
  } catch (error) {
    result.problems.push(`COULD NOT CHECK: ${error.message.split('\n')[0]}`)
  } finally {
    await page.close()
  }
  return result
}

async function main() {
  await mkdir(SCREENSHOT_DIR, { recursive: true })
  // The system Chrome is used, so no separate browser download is needed.
  const browser = await chromium.launch({ channel: 'chrome' })

  await ensureTestUser(browser)
  const scanId = pagesToRun.some((p) => p.needsRealScan) ? await createRealScan(browser) : null

  const results = []
  for (const viewport of viewportsToRun) {
    // One browser window size, two visitors: a stranger (Login, Register) and a signed-in user.
    const size = { viewport: { width: viewport.width, height: viewport.height }, deviceScaleFactor: zoom }
    const stranger = await browser.newContext(size)
    const member = await browser.newContext(size)
    if (pagesToRun.some((p) => p.needsLogin)) await logIn(await member.newPage())

    for (const pageDef of pagesToRun) {
      const context = pageDef.needsLogin ? member : stranger
      const result = await checkOnePage({ context, pageDef, viewport, scanId })
      results.push(result)
      const mark = result.skipped ? 'skip' : result.problems.length === 0 ? 'ok  ' : 'FAIL'
      console.log(`${mark}  ${viewport.label.padStart(4)}  ${pageDef.name}`)
    }
    if (isKeyboardCheck) {
      const problems = await checkHistoryByKeyboard(member)
      results.push({ page: 'history-whole-job', screen: viewport.label, problems })
      console.log(`${problems.length === 0 ? 'ok  ' : 'FAIL'}  ${viewport.label.padStart(4)}  history-whole-job`)
      const alertProblems = await checkAlertsByKeyboard(member)
      results.push({ page: 'alerts-whole-job', screen: viewport.label, problems: alertProblems })
      console.log(`${alertProblems.length === 0 ? 'ok  ' : 'FAIL'}  ${viewport.label.padStart(4)}  alerts-whole-job`)
      const routeProblems = await checkRoutesByKeyboard(member)
      results.push({ page: 'routes-whole-job', screen: viewport.label, problems: routeProblems })
      console.log(`${routeProblems.length === 0 ? 'ok  ' : 'FAIL'}  ${viewport.label.padStart(4)}  routes-whole-job`)
      const trendProblems = await checkTrendAndCompareByKeyboard(member)
      results.push({ page: 'trend-compare-whole-job', screen: viewport.label, problems: trendProblems })
      console.log(`${trendProblems.length === 0 ? 'ok  ' : 'FAIL'}  ${viewport.label.padStart(4)}  trend-compare-whole-job`)
      const downloadProblems = await checkDownloadByKeyboard(member)
      results.push({ page: 'download-whole-job', screen: viewport.label, problems: downloadProblems })
      console.log(`${downloadProblems.length === 0 ? 'ok  ' : 'FAIL'}  ${viewport.label.padStart(4)}  download-whole-job`)
    }
    await stranger.close()
    await member.close()
  }
  await browser.close()

  const reportName = isKeyboardCheck ? 'report-keyboard.json' : isZoomed ? `report-zoom${zoomPercent}.json` : 'report.json'
  await writeFile(path.join(SCREENSHOT_DIR, reportName), JSON.stringify(results, null, 2))

  // Short summary: only the pages that have problems.
  const failing = results.filter((r) => r.problems.length > 0)
  const skipped = results.filter((r) => r.skipped).length // states that do not exist at that width
  console.log(`\n${results.length - failing.length} of ${results.length} checks passed (${skipped} of them skipped).`)
  for (const r of failing) {
    console.log(`\n${r.page} @ ${r.screen}`)
    r.problems.forEach((p) => console.log(`   - ${p}`))
  }
  process.exitCode = failing.length > 0 ? 1 : 0
}

main()
