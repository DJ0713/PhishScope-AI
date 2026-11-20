# PhishScope AI — Technology Stack & Architecture

## Repository Layout

```
PhishScope-AI/
├── backend/                  # Python / FastAPI service
│   ├── app/                  # FastAPI application (routes, models, config)
│   ├── agents/               # Agentic analysis pipeline and orchestration
│   ├── detection/            # Static analysis modules (email, URL, body)
│   ├── mitre/                # ATT&CK mapping logic and data
│   ├── tests/                # pytest test suite
│   └── .venv/                # Python virtual environment (not committed)
├── frontend/                 # React / TypeScript / Vite application
│   ├── src/
│   │   ├── components/       # Reusable UI components
│   │   ├── pages/            # Route-level page components
│   │   ├── services/         # API client (axios wrappers)
│   │   ├── store/            # State management (if used)
│   │   └── types/            # Shared TypeScript types
│   └── public/
├── datasets/                 # Reference data (ATT&CK JSON, phishing wordlists)
├── docs/                     # Architecture diagrams, API docs
└── .kiro/steering/           # Project steering files
```

## Frontend Stack

| Concern | Choice | Notes |
|---------|--------|-------|
| Framework | React 19 | Functional components and hooks only. |
| Language | TypeScript 5 | Strict mode; no `any` without justification. |
| Build tool | Vite 8 | Dev server proxies `/api` to FastAPI. |
| Styling | Tailwind CSS 4 | Utility-first; custom design tokens via CSS variables already defined in `index.css`. |
| Routing | React Router v7 | File-based route organisation under `src/pages/`. |
| HTTP client | Axios | Centralised instance in `src/services/api.ts`; all requests go through it. |
| Charts | Recharts | Risk score gauges, IOC frequency charts. |
| Icons | Lucide React | |

**Key frontend conventions:**
- All API types must be declared in `src/types/` and kept in sync with the backend Pydantic schemas.
- Never construct URLs from untrusted data in the browser. URLs extracted from emails are displayed as plain text or decoded strings — never as `<a href>` links that the browser could prefetch.
- Components receive data as props; side-effects and fetches live in hooks or service modules.

## Backend Stack

| Concern | Choice | Notes |
|---------|--------|-------|
| Language | Python 3.12+ | |
| Web framework | FastAPI 0.162+ | Async endpoints; Pydantic v2 for request/response schemas. |
| ASGI server | Uvicorn | With `watchfiles` for dev reload. |
| Data processing | Pandas 3 + NumPy 2 | Email/URL feature extraction pipelines. |
| ML (optional) | Scikit-learn 1.9 | Heuristic classifiers; must ship without trained model for MVP (rule-based fallback). |
| HTTP (safe fetch) | HTTPX | Used only via the controlled safe-fetch proxy module; never called directly from analysis code. |
| Configuration | python-dotenv | `.env` file; never committed. |
| Linting | Ruff | Replaces flake8/isort/pyupgrade. |
| Testing | pytest 9 + httpx | `backend/tests/`; async tests via `anyio`. |
| Database | SQLite (built-in) | Accessed via raw `sqlite3` or SQLAlchemy Core — no ORM required for MVP. |

**Key backend conventions:**
- All incoming email and URL data is treated as untrusted from ingestion onwards. Sanitise and validate at the FastAPI boundary using Pydantic before passing to analysis modules.
- The `detection/` package contains pure-function analysis modules with no I/O side effects, making them independently testable.
- The `agents/` package orchestrates detection modules; it may carry state across a single analysis run but must not persist state to disk directly.
- The `mitre/` package loads ATT&CK data at startup from a local JSON file in `datasets/`. It must never make live network calls to ATT&CK APIs at analysis time.

## Architecture: Request Flow

```
Browser (React)
    │  POST /api/v1/analyze  { raw_email | url }
    ▼
FastAPI (app/routes/analyze.py)
    │  Pydantic validation → reject malformed input
    ▼
Agent orchestrator (agents/orchestrator.py)
    ├─► EmailParser (detection/email_parser.py)
    ├─► URLExtractor (detection/url_extractor.py)   ← no network calls
    ├─► HeaderAnalyzer (detection/header_analyzer.py)
    ├─► BodyAnalyzer (detection/body_analyzer.py)
    ├─► RiskScorer (detection/risk_scorer.py)
    └─► MITREMapper (mitre/mapper.py)
    │
    ▼  Structured result dict
FastAPI serialises → JSON response
    │
SQLite (app/db.py)  ← analysis result persisted
    │
Browser renders report + dashboard
```

## Integration Guidelines

- **CORS:** FastAPI must whitelist only `http://localhost:5173` (Vite dev) and the production origin. Never use `allow_origins=["*"]` in production.
- **Vite proxy:** `vite.config.ts` proxies `/api` → `http://localhost:8000` so the frontend never hard-codes the backend host.
- **Environment variables:** Backend reads `DATABASE_URL`, `ALLOWED_ORIGINS`, and any external API keys from `.env`. Frontend reads `VITE_API_BASE_URL` from `.env.local`. Neither file is committed.
- **ATT&CK data:** Store the MITRE ATT&CK Enterprise layer JSON in `datasets/mitre_attack_enterprise.json`. Load once at startup; cache in memory.
- **SQLAlchemy is not installed** in the current venv. Use Python's built-in `sqlite3` module or add SQLAlchemy/SQLModel if schema complexity grows.
