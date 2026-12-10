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
//
// Output: screenshots/<page>-<width>.png and screenshots/report.json
//         (with --zoom: screenshots/<page>-<width>-zoom200.png and screenshots/report-zoom200.json)
import { mkdir, writeFile } from 'node:fs/promises'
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

const PAGES = [
  { name: 'design', path: '/design', needsLogin: false },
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
    prepare: async (page) => { await page.getByRole('button', { name: /show \d+ more/i }).click() },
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
  {
    name: 'results-loading', path: '/scan/9002', needsLogin: true,
    // Never answer, so the page stays in its loading state.
    beforeGoto: (page) => page.route('**/api/scan/9002', () => {}),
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

// Each entry: the page size in CSS pixels, plus the label used in file names.
const viewportsToRun = (isZoomed ? LAPTOPS : VIEWPORTS)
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
    await stranger.close()
    await member.close()
  }
  await browser.close()

  const reportName = isZoomed ? `report-zoom${zoomPercent}.json` : 'report.json'
  await writeFile(path.join(SCREENSHOT_DIR, reportName), JSON.stringify(results, null, 2))

  // Short summary: only the pages that have problems.
  const failing = results.filter((r) => r.problems.length > 0)
  console.log(`\n${results.length - failing.length} of ${results.length} checks passed.`)
  for (const r of failing) {
    console.log(`\n${r.page} @ ${r.screen}`)
    r.problems.forEach((p) => console.log(`   - ${p}`))
  }
  process.exitCode = failing.length > 0 ? 1 : 0
}

main()
