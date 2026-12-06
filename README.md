# supply-chain

Supply Chain Attack Analysis Dashboard: a web app that scans a project's npm
dependencies, finds known vulnerabilities, and returns a 0-100 risk score with
fix suggestions.

Think of it as a food-safety inspector for software: every library is an
ingredient, and one poisoned ingredient makes the dish unsafe.

> Status: Part 1, Step 0 (scaffold). No scanning features yet.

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
cp .env.example .env              # then set JWT_SECRET_KEY (see the file)
uvicorn app.main:app --reload     # http://127.0.0.1:8000/api/health
pytest                            # run the tests
```

## Run the frontend

```bash
cd frontend
npm install
npm run dev                       # http://localhost:5173
```
