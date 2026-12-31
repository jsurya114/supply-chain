# Supply Chain Attack Analysis Dashboard

A web app that checks a project's **npm dependencies** for known vulnerabilities, gives the project a
**risk score from 0 to 100**, and tells you what to upgrade first. The app is called **Chain Inspector**.

Think of it as a food-safety inspector for software. An app is a dish made of hundreds of ingredients
(libraries) from strangers, and one bad ingredient makes the whole dish unsafe.

## What it does

- Takes a `package.json`, a `package-lock.json`, or a link to a public GitHub repository.
- Finds every dependency, including the ones your dependencies bring in.
- Checks each one against public vulnerability data ([OSV.dev](https://osv.dev) and [FIRST.org EPSS](https://www.first.org/epss/)).
- Shows a risk score, the list of problems, and copyable commands that fix them.
- Looks for confirmed malware reports and for warning signs (look-alike names, dangerous install-script patterns, package health). Warning signs are hints, not proof.
- Keeps a history of your scans with a score-over-time chart, lets you compare a scan with the previous one, and exports a scan as a PDF.
- Shows the shortest route from your project to each risky package.
- Works on phones, tablets and desktops, and with a keyboard only.

No machine learning: every score comes from a simple rule you can read below.

## Screenshots

![Results page: risk score 64, summary cards and fix suggestions](docs/screenshots/results.png)

| Sign in | New scan |
|---|---|
| ![Login page](docs/screenshots/login.png) | ![New scan page with file drop zone and GitHub link field](docs/screenshots/new-scan.png) |

| Scanning | Scan history |
|---|---|
| ![Scanning panel with radar and progress checklist](docs/screenshots/scanning.png) | ![Scan history table with risk badges](docs/screenshots/history.png) |

One vulnerability opened: what it is, how it got in, and how to fix it. On a phone the same results page looks like this:

| Opened vulnerability | On a phone |
|---|---|
| ![An opened vulnerability](docs/screenshots/vulnerability-open.png) | <img src="docs/screenshots/results-phone.png" alt="Results page on a phone" width="240"> |

The "Scanning" picture shows a made-up scan in progress, because a real one finishes in seconds.
The others are real results.

## Setup

You need **Python 3.11+**, **Node 20.19+ or 22.12+**, **npm** and **git**.
The setup below was followed from a fresh clone on macOS with Python 3.15.2, Node 22.22.3 and npm 10.9.8 (31 December 2026).
Other versions in the ranges above were not tried. npm is also needed at run time: when you scan only a `package.json`, the
server asks npm to build the lockfile. On Windows, activate the virtual environment with `.venv\Scripts\activate` instead of `source`.

### 1. Backend

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
python3 -c "import secrets; print(secrets.token_hex(32))"   # paste the output after JWT_SECRET_KEY= in .env
uvicorn app.main:app --reload                               # API docs: http://127.0.0.1:8000/docs
```

The server will not start until `JWT_SECRET_KEY` is set (at least 32 characters).
The database file `supply_chain.db` is created in `backend/` the first time the server starts. `.env` and `*.db` are never committed.

### 2. Frontend (in a second terminal)

```bash
cd frontend
npm install
npm run dev          # open http://localhost:5173
```

In development, Vite forwards `/api` to the backend on port 8000.

### 3. Test account

There is no built-in account. Click **Create an account** on the sign-in page, or create a test one
while the backend is running:

```bash
curl -X POST http://127.0.0.1:8000/api/auth/register \
  -H "Content-Type: application/json" \
  -d '{"name":"Test User","email":"test@example.com","password":"test-password-123"}'
```

Then sign in with `test@example.com` / `test-password-123`. This is for your own machine only.

### 4. Try it

Drop `sample-project/package-lock.json` onto the New scan page. It is a deliberately outdated project,
so you will see plenty of results.

## More documents

- `docs/case-studies.md`: four known incidents replayed through the tool, with the misses.
- `docs/final-report-outline.md`: chapter plan for the college report, with the real test numbers.
- `docs/viva-questions.md`: likely viva questions with short honest answers, and a table of where each feature is in the code.

## How it works

A scan passes through six stages, like an assembly line. Each stage takes the output of the one before.

| # | Stage | What happens | Code |
|---|---|---|---|
| 1 | **Ingestion** | Reads the uploaded file, or makes a shallow copy of the GitHub repository. Rejects bad input. | `app/ingestion/` |
| 2 | **Dependency resolution** | Lists every direct and nested package with its exact version. With only a `package.json`, npm builds the lockfile first. | `app/parsing/` |
| 3 | **Vulnerability matching** | Asks OSV.dev for known vulnerabilities (severity and fixed version), and EPSS for how likely each is to be exploited. | `app/vulnerabilities/` |
| 4 | **Supply chain checks** | Looks for confirmed malware reports (OSV `MAL-` ids) and reads npm registry facts to raise warning signs: look-alike names, dangerous install-script patterns and package health. | `app/malicious/`, `app/npm_registry/`, `app/signals/`, `app/typosquat/` |
| 5 | **Risk scoring** | Scores each package and the whole project, then ranks the fixes. | `app/scoring/` |
| 6 | **Reporting** | Saves the result in the database, shows it on the dashboard (alerts, routes, history trend, compare) and can export a PDF. | `app/scan_repository.py`, `app/pdf_report/`, `frontend/` |

Scans run in the background. The page asks for progress every 1.5 seconds.

### The score

- **Package score** = `100 × (0.6 × CVSS/10 + 0.4 × EPSS)` for known vulnerabilities, **plus** `100 × (0.20 × behaviour +
  0.15 × typosquat + 0.15 × health)` for the warning signs of Part 2. CVSS says how bad a problem is (0 to 10), EPSS says
  how likely it is to be attacked (0 to 1). Each signal group is the sum of its flags' points, from 0 to 1. The total is
  capped at 100.
- **Phase 1 scoring is unchanged. The signal weights are added on top, so weights are not normalised to 1. This keeps
  old scores stable, and signals alone can reach at most 50 (Medium).** A project with no warning flags scores exactly
  what it scored before.
- **Confirmed malware:** a package with an OSV `MAL-` report scores 100 (Critical), whatever else is known.
- **Project score** = the worst package score, plus up to 10 points for the share of risky packages, capped at 100.
  One critical package cannot be averaged away.
- **Labels:** 0–29 Low, 30–59 Medium, 60–79 High, 80–100 Critical.
- **Fix order** = package score, plus bonuses for packages that many others depend on or that are close to your project.
- **Incomplete checks:** if a check could not be done (the malware check, or the registry was down, partial or out of
  time), the package is marked *incomplete* with the reason. A score of 0 on an incomplete package means "nothing found
  in the checks that ran", never "clean".

Every score comes with a breakdown of where each point came from. Worked examples (the first four use real data):

| Package | Breakdown | Score |
|---|---|---|
| `lodash` 4.17.15 (worst CVSS 8.1, EPSS 0.20608), no flags | 48.6 + 8.2 | **57 Medium** |
| the same lodash plus a "publisher changed" flag (0.35), *hypothetical* | 48.6 + 8.2 + 5.3 (health: 0.35 × 0.15 × 100) | **62 High** |
| `redux` 5.0.1, only the real "publisher changed" flag | 5.3 | **5 Low** |
| `destroy` 1.0.4, that flag plus "no provenance" (0.40) | 6.0 | **6 Low** |
| made-up look-alike name + `curl … \| sh` script + brand new | 18.0 + 13.5 + 4.5 | **36 Medium** |
| a package with a `MAL-` report | set to 100 | **100 Critical** |

The second row shows a real effect: a small warning sign can move a package across a label line (57 Medium to 62 High).
That is why every flag shows its reason and its points, and why flags are small. Signals are hints, not proof.

The weights are in `backend/app/config.py`.

## Test results

Every number below comes from a run that was actually made. Dates are UTC.

| Check | Result | Run on |
|---|---|---|
| Backend tests (offline) | 910 passed | 30 December 2026 |
| Accuracy tests (use the real internet) | 7 passed | 30 December 2026 |
| Frontend tests | 71 passed | 30 December 2026 |
| Frontend lint (oxlint) and build | clean, build succeeded | 30 December 2026 |
| Responsive audit, 9 widths (320px to 1920px), first full run | 432 of 441 passed (5 skipped), 9 could not run (see below) | 30 December 2026 |
| Same pages at 200% browser zoom (simulated), first full run | 144 of 147 passed (1 skipped), 3 could not run | 30 December 2026 |
| Keyboard only, first full run | 106 of 108 passed (1 skipped), 2 could not run | 30 December 2026 |
| `results-show-more` page, re-run after an audit-script fix | 9 of 9 at 9 widths, 3 of 3 at 200% zoom, 12 of 12 keyboard | 30 December 2026 |

The "could not run" checks were all on one page, `results-show-more`. The results page has several "Show N more" buttons,
and the audit script could not tell which to click. That was a mistake in the audit script, not in the app, and the
script was fixed (the check itself was not changed). Only that page was re-run.

**The audits were run on 30 December 2026 (numbers above) and were not re-run after this date.** Changes made later
are covered by the backend and frontend tests, not by the audits.

Some audit checks are skipped because the state does not exist at that size (the phone menu on a wide screen).
They count as passed. The audits flag sideways scrolling, anything wider than the screen, touch targets under 44px,
and text under 16px in phone inputs. The keyboard run also does whole jobs without a mouse: History (delete,
"Show more", open a scan), alerts, routes, the trend chart and compare, and the PDF download.

There is no type checker in this project (the frontend is plain JavaScript and the backend has no mypy). Backend code has type hints, but nothing checks them.

```bash
# the backend commands need the virtual environment active: cd backend && source .venv/bin/activate
cd backend && pytest                        # offline tests
cd backend && pytest -m live -s             # accuracy tests (need the internet)

cd frontend && npm test && npm run lint && npm run build
cd frontend && node scripts/responsive-check.mjs              # the audit; needs both servers running and Google Chrome
cd frontend && node scripts/responsive-check.mjs --zoom=200
cd frontend && node scripts/responsive-check.mjs --keyboard
```

### Case studies

Four known incidents were replayed through the real scan pipeline, offline, from recorded OSV, npm registry and EPSS answers
(nothing is installed or run): event-stream, ua-parser-js, a Log4Shell-style npm analogue, and an XZ-style simulation.
The results include misses (for example, the publisher-change signal did not fire for event-stream 3.3.6, and ua-parser-js
is shown as an ordinary vulnerability, not confirmed malware). Read `docs/case-studies.md` for the results table, the dates
of each live run and each `npm audit`, and what the cases do and do not show. Results can change over time.

### Accuracy compared with `npm audit`

Both tools were run on `sample-project/` (60 packages) on 29 December 2026:

| | Result |
|---|---|
| Advisories reported by `npm audit` | 61 |
| Advisories reported by this scanner | 61 |
| Found by both | 61 (none missing, none extra) |
| Same severity level | 56 of 61 |

The totals change over time, because new advisories are published.

The 5 differences are not calculation errors: GitHub's severity word for those advisories does not match
the CVSS score it publishes. This app calculates severity from the CVSS score.
Reproduce with `cd backend && PYTHONPATH=. .venv/bin/python scripts/compare_with_npm_audit.py ../sample-project`.

## Limitations

- **npm only.** Python, Java and other ecosystems are not supported. Only the `package.json` and `package-lock.json` in the top
  folder of a repository are read. Only public GitHub repositories can be scanned.
- **The code inside packages is never read.** Looking inside each downloaded package (a planned step) was skipped; see Future scope.
  Only registry facts, install-script text and OSV reports are used.
- **Known problems only.** It does not discover new bugs inside code. Brand-new vulnerabilities may be missing.
- **Scores are estimates**, not proof that a package is safe or unsafe.
- **Only an OSV `MAL-` report counts as confirmed malware.** The tool classifies by the id type. An advisory titled
  "Embedded malware" that has a `GHSA-` id (as for the hijacked ua-parser-js versions) is shown as an ordinary
  vulnerability, not as confirmed malware. See `docs/case-studies.md`.
- **Checks that need the npm registry cannot run for versions it no longer holds.** Removed malicious versions (event-stream
  3.3.6, ua-parser-js 0.7.29) have no publisher or install-script facts, so those signals cannot fire. The package is marked
  "not fully checked", never "clean".
- **Not a detector of new attacks.** A report with no severity score adds nothing to the score unless it is a `MAL-` report.
  The case studies are examples, not an accuracy measurement. A simulated takeover pattern (publisher change) scores Low.
- **Look-alike names are only caught when they are close.** The typosquatting check finds a name that is one letter
  off a popular package (added, removed, changed, or two neighbouring letters swapped) or that differs only by
  dashes, dots or underscores. Look-alikes more than one letter away, and scope tricks (an unscoped copy of a scoped
  name), are not detected. It also only knows about the popular names in its list, so a copy of an unpopular package
  is not caught, and a flag is a risk estimate, not proof.
- **Install-script and health flags are small hints.** Only dangerous install-script patterns (such as `curl ... | sh`)
  are flagged, and the script is only read, never run; a harmless-looking `node setup.js` that does something bad
  inside `setup.js` is not caught. Health flags (new package, changed publisher, very few downloads, abandoned) are
  true for many honest packages too: for example, `redux`, `destroy` and `toidentifier` are flagged for a normal
  hand-over of maintainers. Unknown data is never flagged, and each flag adds only a few points.
  A list of dangerous patterns can never be complete: a determined author can spell the same thing in a way we do not
  match, so a package with no install-script flag is not proven safe. Known gaps: a payload after a `#` comment that
  contains a quote, the text inside `sh -c "..."` and `env -S "..."`, and BSD options that take a value (such as
  `sudo -c staff sh`). A coarse backup rule flags any install script that mentions `curl`, `wget`, `Invoke-WebRequest`,
  `Invoke-RestMethod` or an `http(s)://` address at a lower level (0.5); it needs no parsing, but it also flags honest
  scripts that only print a link. On our 176 real packages it flags none, but only one of them (fsevents) has an
  install script, so that is weak evidence.
- **Publisher-change checks are simple.** (a) A person publishing after a build robot ("GitHub Actions") is not
  flagged, because the robot is treated as normal on either side. (b) We compare only the two newest releases, so an
  attacker who publishes twice can make a publisher change look like a normal sequence. Treat the flag as a hint.
- **Check fix commands before running them.** The command for a nested package forces every copy to the new version,
  which can break things. A fix may also be a big version jump, so test your app afterwards.
- **Trend and compare group scans by project name only.** Two different projects with the same name are shown
  together. The PDF report limits very long lists and says how many rows are not shown.
- **Accounts are basic:** no password reset, email verification or "log out everywhere". Login attempts are limited
  (5 failures per email and 20 per address in 15 minutes), which can also lock a real user out for a while.
- **Built for one user or a demo.** Scans run inside the web server and the lookup cache is lost on restart.
- **Not tested with a screen reader.**
- **Browsers:** the audits ran in Google Chrome only. Firefox and Safari were not audited.
- **Responsiveness was audited on 30 December 2026 and not re-checked after later changes.**
- **No type checker** was run on the code (see Test results).
- **Live results change over time.** OSV, EPSS and the npm registry are live services. The same lockfile can give a different
  result on another day, and the live accuracy tests depend on the internet.

## Project layout

```
backend/              FastAPI app, SQLite, pytest tests
  app/auth/             register, login, tokens, login limiting
  app/ingestion/        file upload checks, GitHub clone
  app/parsing/          package.json and package-lock.json readers, dependency tree
  app/vulnerabilities/  OSV and EPSS clients, cache, CVSS maths
  app/malicious/        confirmed malware reports (OSV MAL- ids)
  app/npm_registry/     npm registry facts (publisher, age, downloads, install scripts)
  app/typosquat/        look-alike name matching
  app/signals/          warning signs (install scripts, health, look-alike names)
  app/scoring/          risk formula, project score, fix ranking, routes
  app/pdf_report/       PDF export (ReportLab)
  scripts/              npm audit comparison, end-to-end demo, case-study recorder
  tests/                offline tests; case_study_fixtures/ holds lockfiles only (DO NOT INSTALL)
frontend/             React (Vite): Login, Register, New Scan, Results, History
  src/styles/theme.css  every colour, font and spacing value
  scripts/              responsive, zoom and keyboard audit (not re-run after 30 Dec 2026)
sample-project/       outdated npm project used for demos and accuracy tests
docs/                 case-studies.md, final-report-outline.md, viva-questions.md, screenshots/
```

## API

| Method and path | Sign-in needed | What it does |
|---|---|---|
| `POST /api/auth/register` | no | creates an account `{name, email, password}` |
| `POST /api/auth/login` | no | returns a 15-minute access token and sets a refresh cookie. Too many wrong tries give `429` with a `Retry-After` header (see Security notes) |
| `POST /api/auth/refresh` | cookie | swaps the cookie for a new access token and a new cookie |
| `POST /api/auth/logout` | cookie | cancels the refresh token and clears the cookie |
| `GET /api/auth/me` | yes | the signed-in user |
| `POST /api/scan` | yes | uploads a file, returns `{scan_id}` at once |
| `POST /api/scan/github` | yes | scans `{url}`; the downloaded copy is deleted afterwards |
| `GET /api/scan/{id}` | yes | progress while running, full result when done. A finished scan has, per package: `flags` (warning signs, each with `signal_id`, `category`, `points`, `reason`), `malicious` (confirmed malware report: `ids`, `urls`, `message`, or `null`), `incomplete` and `incomplete_reasons`, `score_parts` (how the score was built), `malware_checked` and `registry_status` (`complete`, `partial`, `unavailable` or `skipped`). The `summary` has `signals_checked`, `malware_packages`, `incomplete_packages`, `unchecked_count`, `skipped_for_time_count`, `unavailable_count` and `partial_count`. For scans made before the supply chain checks existed, all of these are `null` (or `false` for `signals_checked`): "not run", never "clean" |
| `GET /api/scan/{id}/report.pdf` | yes | the finished scan as a PDF download (owner only: someone else's scan is 404, a scan still running is 409). Made on the server with ReportLab from the stored scan data; text from packages is escaped and hidden or undrawable characters are shown as `\uXXXX`. Long lists are limited and say how many are not shown |
| `GET /api/scans` | yes | your scan history, newest first: `?limit=20&offset=0` (limit 1 to 100), returns `{scans, total}`. Each item has `project_name`, `project_score`, `project_label`, `vulnerable_packages`, `signals_checked`, `malware_packages` and `incomplete_packages` (the last two are `null` for scans made before the supply chain checks, never `0`). The History page draws its trend chart from `?limit=100`, grouping by project name |
| `DELETE /api/scan/{id}` | yes | deletes one of your scans (204). A scan that is still running gives 409 |

`cd backend && PYTHONPATH=. .venv/bin/python scripts/demo_end_to_end.py` walks through all of these
against a running server.

## Security notes

- Passwords are stored only as bcrypt hashes. A wrong email and a wrong password give the same message.
- **Two tokens, like a gym.** The access token is a 15-minute day pass kept only in the browser's memory.
  The refresh token is a 7-day membership card in an `httpOnly`, `SameSite=Strict` cookie that page scripts cannot read.
  The database stores only a hash of it.
- **Login limiting.** Only wrong logins count. After 5 wrong tries for one email, or 20 from one IP address, within 15 minutes,
  further tries get `429` with `Retry-After`, and the password is not even checked (so a right password during a lockout
  is refused too). Unknown emails are counted the same way with the same message, so nothing reveals who has an account.
  A correct login clears that email's counter (not the IP's). The numbers are stored in the database as keyed hashes, never
  as emails or addresses. `X-Forwarded-For` is ignored unless `LOGIN_TRUST_PROXY_HEADERS=true` (then only its last address
  is used, and only if it is a valid address). IPv6 clients are counted by their /64 network. A try is written down before the
  password check, so parallel guesses cannot beat the count. The limits and the window can be changed in `backend/.env` (`LOGIN_MAX_FAILURES_PER_EMAIL`,
  `LOGIN_MAX_FAILURES_PER_IP`, `LOGIN_WINDOW_MINUTES`), for example when a whole college lab shares one IP during a demo.
  Limiting by email means someone could deliberately lock a known email out for 15 minutes. That trade-off is accepted for this project.
- Every refresh swaps the card for a new one. If an old card shows up again, it may have been copied, so that
  whole login is cancelled. Logging out cancels it on the server.
- So that two open tabs don't sign each other out, tabs take turns refreshing, and a card swapped in the last
  10 seconds is still accepted. The trade-off: a stolen card replayed within those 10 seconds is not noticed.
- You can only see, list or delete your own scans. Someone else's scan returns 404, as if it did not exist.
  A scan that is still running cannot be deleted, so it never disappears halfway through.
- GitHub links must look like `https://github.com/owner/repo`. Symlinks and oversized files are refused.
- `package.json` is cleaned before npm sees it: only registry versions, no git, web or file dependencies.
- Fix commands are only shown when the package name and version look normal, so a hostile name cannot slip
  into your terminal.
- CORS allows only the exact `FRONTEND_ORIGIN`. Set `COOKIE_SECURE=true` when serving over https.
- **When hosting:** a package inside the npm registry can still point npm at another address. Limit the backend's
  network access to `registry.npmjs.org`, `api.osv.dev`, `api.first.org` and `github.com`.

## Data sources

Our code is MIT licensed. The data files below are separate and keep their own licenses.

- **Popular package names** (`backend/app/data/popular_packages.json`, used to spot look-alike names): the list
  from the `npm-high-impact` package by Titus Wormer (wooorm), MIT licensed, version and date recorded in the file.
  Its names were crawled via [ecosyste.ms](https://ecosyste.ms). The `ecosyste.ms` website footer lists
  CC BY-SA 4.0 for its data, so we treat this file as CC BY-SA 4.0 and give credit here.
  **That license was read from the website footer. It is not an explicit statement about this data set,** so
  check it again before redistributing. The file stays separate from our code. Refresh it about twice a year with
  `cd backend && PYTHONPATH=. .venv/bin/python scripts/refresh_popular_packages.py`.
  The script uses one reviewed, pinned version of the source package (sha512 checked), limits download and unzip size,
  refuses a list that loses more than 10% of its names, prints every added and removed name, and stops until a person
  approves any added name that looks like an old one or any removed top-1,000 name. It writes through a temporary file.
- **Vulnerabilities and malware reports:** [OSV.dev](https://osv.dev). **Exploit probability:** FIRST.org EPSS.
  **Package facts:** the public npm registry and downloads API.

## Future scope

More ecosystems, a command-line tool and CI plugin. Ideas we left out on purpose:

- Reading the code inside each downloaded package (static inspection of the package files, never running them) to catch
  what install-script checks cannot see.
- Treating advisories titled "Embedded malware" or "Malicious package" that have a `GHSA-` id (no `MAL-` id) as "probable
  malware, review needed". This must never be shown as confirmed malware, and it was not built.
