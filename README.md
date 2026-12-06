# supply-chain

Supply Chain Attack Analysis Dashboard: a web app that scans a project's npm
dependencies, finds known vulnerabilities, and returns a 0-100 risk score with
fix suggestions.

Think of it as a food-safety inspector for software: every library is an
ingredient, and one poisoned ingredient makes the dish unsafe.

> Status: Part 1, Steps 0 to 7 done (parser, vulnerability lookup, EPSS, scoring, scan API, login, dashboard).

## Folder layout

```
backend/    FastAPI app, auth, Python analysis modules, pytest tests
frontend/   React (Vite) dashboard with login, register and scan pages
```

## Run the backend

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env              # then set JWT_SECRET_KEY (the file shows how)
uvicorn app.main:app --reload     # http://127.0.0.1:8000/docs
pytest                            # run the tests
```

The server refuses to start until `JWT_SECRET_KEY` is set (at least 32 characters).

## Run the frontend

Start the backend first, then:

```bash
cd frontend
npm install
npm run dev                       # http://localhost:5173
```

In development Vite forwards `/api` requests to the backend on port 8000
(see `frontend/vite.config.js`), so no CORS setup is needed.
Open http://localhost:5173, create an account, and start a scan.

## Security note for deployment

When only `package.json` is uploaded, the server runs `npm install --package-lock-only`.
We validate the top-level dependencies, but a package *inside* the npm registry can
itself depend on a git or http address, and npm would follow it. Code cannot fully
prevent this, so when hosting this app, run the backend where network access is
limited to `registry.npmjs.org` (container or firewall egress rule). Uploading
`package-lock.json` never triggers any download and is not affected.
