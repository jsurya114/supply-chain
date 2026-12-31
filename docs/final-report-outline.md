# Final report outline (college report)

A chapter-by-chapter plan. Each chapter says what to write and where the evidence is in the repository.
**Rule for the report: every number must come from a run that was actually done, with its date. If a number is not in this
file, the README or `docs/case-studies.md`, do not use it.**

## 1. Problem
- Modern apps are built from hundreds of packages written by strangers; one bad package can compromise the whole app (a supply chain attack).
- Real incidents to cite: event-stream (2018), ua-parser-js (2021), Log4Shell (2021, Java), XZ Utils (2024, C). See `docs/case-studies.md`.
- Aim: a dashboard that checks npm dependencies, gives a risk score and says what to fix first, using simple rules that can be explained.
- Evidence: `README.md` (What it does).

## 2. Related work
- Write what each tool does and where this project differs. Do not claim results for tools we did not run.
- `npm audit` (GitHub advisories): we ran it for comparison. Evidence: README "Accuracy compared with `npm audit`", `backend/scripts/compare_with_npm_audit.py`, and the `npm-audit-2026-12-30.json` files in the case-study fixtures.
- OSV.dev (vulnerability and malware reports) and FIRST.org EPSS (exploit probability): the data sources we use. Cite their own documentation.
- Typosquatting and install-script attacks: cite published sources you read. Add them yourself; this repository does not contain them.

## 3. Requirements
- Functional: upload `package.json` or `package-lock.json` or a public GitHub link; list direct and nested dependencies; find vulnerabilities and confirmed malware; score each package and the project; suggest fixes; history, trend, compare, PDF export; accounts.
- Safety: never run or import code from a scanned package; limits on size and time; honest wording ("estimates, not proof"; unknown is never shown as clean).
- Interface: mobile first, keyboard accessible, 44px tap targets, no gradients, one accent colour.
- Evidence: README (What it does, Limitations); `backend/app/config.py` (limits).

## 4. Design
- Six-stage pipeline: ingestion, dependency resolution, vulnerability matching, supply chain checks, risk scoring, reporting. Evidence: README "How it works"; `backend/app/scan_runner.py`.
- Scoring formula and its reasons (worst package decides the project). Evidence: `backend/app/scoring/risk_formula.py`, `project_score.py`, README "The score".
- Deviation to state plainly: the Phase 2 signal weights are added on top of the Phase 1 formula, so weights do not sum to 1. Evidence: README "The score".
- "Never look clean" rule: incomplete checks are marked, never shown as clean. Evidence: `backend/app/scoring/signal_score.py` (`incomplete_reasons`).
- Authentication design: short access token in memory, refresh token in an `httpOnly` cookie, rotation and reuse detection, login limiting. Evidence: `backend/app/auth/`, README "Security notes".
- Database: SQLite, `backend/app/database.py`, `scan_repository.py`.

## 5. Implementation
- Backend (FastAPI): ingestion, parsing, OSV and EPSS clients with caching and retries, malware lookup, registry lookup, signals, scoring, PDF export. Evidence: `backend/app/` (folders listed in the README "Project layout").
- Frontend (React and Vite): pages `Login`, `Register`, `NewScan`, `Results`, `ScanHistory`; route graph, alerts, trend chart, compare, PDF button. Evidence: `frontend/src/`.
- Where to find each feature: the table at the end of `docs/viva-questions.md`.
- Step 6 (reading the code inside packages) was skipped on purpose; it is in the README Future scope.

## 6. Testing
Real final numbers (all runs on 30 December 2026, UTC):

| Check | Result | Run on |
|---|---|---|
| Backend tests (offline) | 910 passed | 30 December 2026 |
| Accuracy tests (live, real internet) | 7 passed | 30 December 2026 |
| Frontend tests | 71 passed | 30 December 2026 |
| Frontend lint (oxlint) and build | clean, build succeeded | 30 December 2026 |
| Responsive audit, 9 widths, first full run | 432 of 441 passed (5 skipped), 9 could not run | 30 December 2026 |
| Audit at 200% zoom, first full run | 144 of 147 passed (1 skipped), 3 could not run | 30 December 2026 |
| Keyboard-only audit, first full run | 106 of 108 passed (1 skipped), 2 could not run | 30 December 2026 |
| `results-show-more` re-run after an audit-script fix | 9 of 9, 3 of 3, 12 of 12 | 30 December 2026 |

- The 14 checks that "could not run" were one audit-script mistake (two "Show N more" buttons matched), not an app bug. The script was fixed; the check was not loosened.
- The audits were run on 30 December 2026 and not re-run after that date.
- No type checker was run (no mypy, no tsc).
- Accuracy against `npm audit` on `sample-project/` (29 December 2026): 61 and 61 advisories, 56 of 61 same severity. Evidence: README.
- Evidence: `backend/tests/`, `frontend/src/**/*.test.js`, `frontend/scripts/responsive-check.mjs`.

## 7. Case studies
Copied unchanged from `docs/case-studies.md` (live runs and `npm audit` runs on 30 December 2026; results can change over time):

| Case | Package | Result | Package score | Project score | `npm audit` (30 Dec 2026) |
|---|---|---|---|---|---|
| 1. event-stream (2018) | flatmap-stream 0.1.1 | **Detected**: confirmed malware report `MAL-2025-20690` | 100 Critical | 100 Critical | 2 critical (event-stream, flatmap-stream) |
| 1. event-stream (2018) | event-stream 3.3.6 | **Partly detected**: through the GHSA advisory only. **The publisher-change signal missed** (the registry no longer holds this version) | 59 Medium | | critical (direct), through the "Critical severity vulnerability that affects event-stream and flatmap-stream" advisory (same run as the row above) |
| 2. ua-parser-js (2021) | 0.7.29 | **Partly detected** as an ordinary vulnerability. No `MAL-` report in OSV, so **not** shown as confirmed malware. Install script **not checked** | 53 Medium | 63 High | 1 high |
| 2. ua-parser-js (2021) | 0.8.0 | same | 54 Medium | 64 High | 1 high |
| 2. ua-parser-js (2021) | 1.0.0 | same | 54 Medium | 64 High | 1 high |
| 3. Log4Shell-style, **npm analogue** (not Log4Shell) | json-schema 0.2.3, four hops deep | **Found** (CVE-2021-3918, CVSS 9.8) but scored High, not Critical | 60 High | 61 High | 4 critical, 3 moderate |
| 4. XZ Utils | not an npm package | **SIMULATION only, not a detection**. Score Low | 6 Low | 6 Low | not applicable |

- What this shows and what it does not: see `docs/case-studies.md`, including the misses (event-stream publisher-change signal, ua-parser-js not classified as malware) and why the XZ result is a simulation, not evidence.

## 8. Limitations
- Copy from the README "Limitations": npm only; top-folder files only; public GitHub only; no code inspection of packages; install-script pattern list never complete; registry-dependent checks; estimates not proof; publisher-change limits; "Embedded malware" advisories not treated as confirmed malware; screen reader untested; Chrome only; responsiveness not re-checked after 30 December 2026; no type checker; live results change over time; login lockout trade-off.

## 9. Future scope
- Read the code inside packages (static only), probable-malware wording for "Embedded malware" advisories, more ecosystems, a command-line tool and CI plugin. Evidence: README "Future scope".

## 10. Conclusion
- State what was built and what the evidence supports: a rule-based, explainable scanner that finds known vulnerabilities and confirmed malware reports, flags a few warning signs, and says plainly when it could not check.
- State what it did not show: it is not a detector of new attacks, and four case studies are examples, not an accuracy measurement.

## Appendix: where each document is
- `README.md` setup, score, limits, API, security notes.
- `docs/case-studies.md` the four cases with dates.
- `docs/viva-questions.md` likely questions and a code-location table.
