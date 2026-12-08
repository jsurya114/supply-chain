# Supply Chain Attack Analysis Dashboard

A web app that scans a project's **npm dependencies**, finds known vulnerabilities, and returns a
**0 to 100 risk score** with prioritised fix suggestions.

Think of it as a food-safety inspector for software: an app is a dish made of hundreds of
ingredients (libraries) from strangers, and one poisoned ingredient makes the dish unsafe.

> **Status: Part 1 complete** (Steps 0 to 8). Part 2 (supply chain signals such as typosquatting and
> install scripts, dependency graph, scan history, PDF export) is designed for but not built yet.

## What it does

1. Sign in, then paste a public GitHub link or upload `package.json` / `package-lock.json`.
2. The backend builds the full dependency tree (direct and transitive packages).
3. Every package is checked against OSV.dev for known vulnerabilities (CVSS severity, fixed versions).
4. FIRST.org EPSS adds the probability that each CVE is exploited in the real world.
5. A rule-based score and a ranked fix list are saved and shown on the dashboard.

## How the score works (no machine learning)

- **Package score** = `100 × (0.6 × CVSS/10 + 0.4 × EPSS)`, using the package's worst severity and its
  highest exploit chance. Weights live in `backend/app/config.py`.
- **Project score** = the worst package score plus up to 10 points for the share of risky packages
  (capped at 100), so one critical package cannot be averaged away.
- **Labels:** 0-29 Low, 30-59 Medium, 60-79 High, 80-100 Critical.
- **Fix order** = package score + bonuses for packages many others depend on and for packages close to the project.

## Project layout

```
backend/            FastAPI app, analysis modules, SQLite, pytest tests
  app/auth/           register, login, bcrypt, JWT, "current user" check
  app/ingestion/      file upload checks, safe shallow GitHub clone
  app/parsing/        package.json / package-lock.json parser, dependency tree
  app/vulnerabilities/ OSV client, EPSS client, cache, retries, CVSS maths
  app/scoring/        risk formula, project score, dependency paths, fix ranking
  scripts/            compare_with_npm_audit.py, demo_end_to_end.py
frontend/           React (Vite) dashboard: Login, Register, New Scan, Results
sample-project/     deliberately outdated npm project used for demos and accuracy tests
```

## Run it

**Backend** (Python 3.11+):

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env              # then set JWT_SECRET_KEY (the file shows how)
uvicorn app.main:app --reload     # http://127.0.0.1:8000/docs
```

The server refuses to start until `JWT_SECRET_KEY` is set (at least 32 characters) and `FRONTEND_ORIGIN` is an exact
address (default `http://localhost:5173`). Optional: `COOKIE_SECURE=true` (https), `ACCESS_TOKEN_EXPIRE_MINUTES` (default 15).
`npm` and `git` must be installed (used to resolve `package.json` and to clone repositories).

**Frontend** (start the backend first):

```bash
cd frontend
npm install
npm run dev                       # http://localhost:5173
```

In development Vite forwards `/api` to the backend on port 8000, so no CORS setup is needed.

**Quick demo:** open http://localhost:5173, create an account, choose "Upload a file", and upload
`sample-project/package-lock.json`. Or, with the backend running:

```bash
cd backend && PYTHONPATH=. .venv/bin/python scripts/demo_end_to_end.py
```

## API

| Method and path | Needs token | What it does |
|---|---|---|
| `POST /api/auth/register` | no | create an account `{name, email, password}` |
| `POST /api/auth/login` | no | returns a 15-minute access token (JSON) and sets the refresh token as an httpOnly cookie |
| `POST /api/auth/refresh` | cookie | swaps the refresh cookie for a new access token and a new cookie (rotation) |
| `POST /api/auth/logout` | cookie | cancels the refresh token on the server and clears the cookie |
| `GET /api/auth/me` | yes | the signed-in user |
| `POST /api/scan` | yes | upload a file, returns `{scan_id}` at once |
| `POST /api/scan/github` | yes | `{url}`, shallow clone to a temp folder (deleted afterwards) |
| `GET /api/scan/{id}` | yes | status while running, full result when done. Someone else's scan gives 404 |

Interactive docs are at `/docs`.

## Tests

```bash
cd backend
pytest              # 302 fast offline tests
pytest -m live -s   # 4 accuracy tests that use the real internet (OSV, EPSS, npm audit)
cd ../frontend && npm run lint && npm run build
```

## Accuracy: comparison with `npm audit`

Both tools were run on `sample-project/` (5 direct dependencies, 60 packages in total):

| | npm audit | This scanner |
|---|---|---|
| Vulnerable packages | 11 | 11 |
| Advisories found | 60 | 60 |
| Advisories found by both | 60 (100%) | 60 (100%) |
| Missing from ours / extra in ours | 0 / 0 | 0 / 0 |
| Same severity level | 55 of 60 | |

The 5 severity differences are not calculation errors. GitHub's own severity word for those advisories
does not match the CVSS score it publishes (for example a CVSS 7.5 advisory labelled "moderate" by npm,
where the CVSS bands say High). We compute the score from the CVSS vector exactly as the specification
defines. Reproduce it with `backend/scripts/compare_with_npm_audit.py ../sample-project`.
Results can change over time as new vulnerabilities are published.

## Security notes

- Passwords are stored only as bcrypt hashes.
- **Two tokens (gym analogy).** The *access token* is a 15-minute day pass (a signed JWT) kept only in the
  browser's memory, never in `localStorage`. The *refresh token* is a 7-day membership card: 32 random bytes in an
  `httpOnly`, `SameSite=Strict` cookie whose path is `/api/auth`, so page scripts cannot read it and the browser sends
  it only to login/refresh/logout. When the day pass expires the frontend silently swaps the card for a new pass.
- **Rotation and reuse detection.** Every refresh cancels the old card and issues a new one. If a cancelled card is
  shown again (a sign it was copied), every card from that login is cancelled.
- **Two open tabs.** Tabs take turns refreshing (a browser lock). As a backup, a card swapped in the last 10 seconds
  is still accepted while that login is alive. The trade-off: a stolen card replayed inside those 10 seconds is not
  noticed. A logged-out card is never accepted.
- The database stores only a SHA-256 hash of each refresh token, and expired rows are deleted on every login and refresh.
- **Logout is real:** the server cancels the card. A day pass that was already issued simply runs out within 15 minutes.
- **CORS** allows only the exact `FRONTEND_ORIGIN` (never `*`) with credentials. The server refuses to start otherwise.
  Set `COOKIE_SECURE=true` when serving over https. The cookie is `SameSite=Strict`, so the frontend and the API must be
  on the same *site* (for example `app.example.com` and `api.example.com`, or the Vite proxy in development).
- A wrong email and a wrong password give the same message, and the server does the same work for both.
- Every scan belongs to its user. Another user's scan returns 404, the same as a scan that does not exist.
- GitHub links must be plain `https://github.com/owner/repo`. Files from a cloned repo are read only if they are
  real files (no symlinks) under the size limit.
- A `package.json` is sanitised before npm sees it: only registry versions are allowed, no git/http/file
  dependencies, `overrides` or `workspaces`. The npm registry is pinned.
- **Deployment:** a package *inside* the npm registry can depend on a git or http address, and npm would follow
  it. Code cannot fully prevent this, so when hosting this app limit the backend's network access to
  `registry.npmjs.org`, `api.osv.dev`, `api.first.org` and `github.com` (container or firewall rule).
  Uploading `package-lock.json` never triggers any download.

## Limitations (please read)

- **npm only.** PyPI, Maven and others are future work. Only the top folder of a repository is read (no monorepos).
- **Depends on public databases.** Brand-new vulnerabilities may be missing, and results can differ slightly from other tools.
- **Scores are risk estimates, not proof** that a package is unsafe or safe. This tool finds known problems; it does not
  discover new bugs inside code.
- **Supply chain signals are Part 2.** Typosquatting, risky install scripts, obfuscation, package health and the
  known-malicious lookup (event-stream, ua-parser-js style incidents) are not built yet. A vulnerability that has no
  severity (for example a malicious-package report) currently adds nothing to the score.
- **Not built:** rate limiting on login (a limit should be added before public hosting), password reset, email
  verification and a "log out everywhere" button.
- **Cache is in memory** and resets when the server restarts. Scans run inside the web process, which is fine for a
  single user or a demo but not for heavy traffic.
- Large dependency trees make the result large (about 180 KB for 440 packages).

## Future scope

More ecosystems, a VS Code extension and CLI, a CI plugin, sandboxed dynamic analysis, automatic upgrade pull
requests, signed provenance checks (Sigstore, SLSA), and an optional ML classifier.
