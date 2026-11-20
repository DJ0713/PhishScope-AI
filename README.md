# PhishScope AI

An agentic phishing investigation and threat intelligence platform.  
Submit a raw email or suspicious URL and receive a structured, evidence-backed threat report mapped to the [MITRE ATT&CK](https://attack.mitre.org/) framework — in seconds.

## Repository layout

```
PhishScope-AI/
├── backend/           Python / FastAPI analysis service
│   ├── app/           FastAPI entry point, config, DB, routes
│   ├── agents/        Analysis orchestrator
│   ├── detection/     Pure-function detection modules
│   ├── mitre/         ATT&CK mapping
│   └── tests/         pytest test suite
├── frontend/          React / TypeScript / Vite dashboard
│   └── src/
│       ├── services/  Axios API client
│       └── types/     TypeScript interfaces (mirror backend schemas)
├── datasets/          Local reference data (ATT&CK JSON, wordlists)
├── docs/              Architecture notes, API docs
└── .kiro/steering/    Project steering documents
```

## Prerequisites

| Tool | Minimum version |
|------|----------------|
| Python | 3.12 |
| Node.js | 20 LTS |
| npm | 10 |

## Quick start

### 1 — Backend

```powershell
cd backend

# Create and activate a virtual environment (first time only)
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# Install dependencies
pip install -r requirements.txt

# Configure environment
copy .env.example .env
# Edit .env as needed (defaults work for local development)

# Start the API server
uvicorn app.main:app --reload --port 8000
```

The API will be available at `http://127.0.0.1:8000`.  
Interactive docs (debug mode only): `http://127.0.0.1:8000/docs`

### 2 — Frontend

```powershell
cd frontend

# Install dependencies
npm install

# Configure environment
copy .env.example .env.local
# VITE_API_BASE_URL can remain empty — the Vite proxy handles /api routing.

# Start the dev server
npm run dev
```

The dashboard will be available at `http://localhost:5173`.  
All `/api` requests are proxied to the FastAPI backend automatically.

### 3 — MITRE ATT&CK dataset

The MITRE mapper requires a local copy of the ATT&CK Enterprise STIX data.  
See [`datasets/README.md`](datasets/README.md) for download instructions.

## Running tests

```powershell
# Backend
cd backend
.\.venv\Scripts\Activate.ps1
pytest tests/ -v --tb=short

# Frontend (after adding Vitest — see standards.md)
cd frontend
npm run test
```

## Linting and type checks

```powershell
# Backend
cd backend
ruff check .
ruff format --check .

# Frontend
cd frontend
npm run lint
npx tsc --noEmit
```

## Security notes

- Submitted emails and URLs are treated as adversarial input from the moment
  they reach the API boundary.
- Extracted URLs are **never visited automatically**. Any redirect-chain
  analysis goes through the `SafeFetchProxy` class with strict controls.
- MITRE technique mappings are validated against the local dataset — no
  speculative or fabricated mappings.
- API keys and secrets live in `.env` only. See `.env.example` for the full
  list of required variables.

## Steering documents

Detailed product, architecture, and coding-standards documentation lives in
[`.kiro/steering/`](.kiro/steering/).
