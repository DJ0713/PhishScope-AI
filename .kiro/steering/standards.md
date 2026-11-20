# PhishScope AI — Coding Standards, Security Practices & Conventions

## General Principles

- Correctness before speed. A wrong verdict is worse than a slow one.
- Every analysis output must be traceable to a specific, observable input signal. No inference without evidence.
- Treat all submitted email and URL content as adversarial input from ingestion to output.

---

## Python (Backend)

### Style & Formatting

- **Formatter/linter:** Ruff (already installed). Run `ruff check` and `ruff format` before committing. Configuration lives in `backend/pyproject.toml` (create if absent).
- Line length: 100 characters.
- Use Python 3.12+ type annotations on all function signatures. No bare `Any` without an inline comment explaining why.
- Prefer `pathlib.Path` over `os.path` for file operations.
- Use f-strings for string interpolation; avoid `%` formatting and `.format()`.

### Module Conventions

```
backend/
├── app/
│   ├── main.py          # FastAPI app factory, lifespan, middleware
│   ├── config.py        # Settings loaded from .env via pydantic-settings
│   ├── db.py            # SQLite connection and schema setup
│   └── routes/          # One file per resource (analyze.py, history.py)
├── agents/
│   └── orchestrator.py  # Calls detection modules, assembles final result
├── detection/
│   ├── email_parser.py  # Parses raw email into structured EmailSample
│   ├── url_extractor.py # Regex-based URL extraction, no network I/O
│   ├── header_analyzer.py
│   ├── body_analyzer.py
│   └── risk_scorer.py   # Weighted signal aggregation → 0–100 score
├── mitre/
│   └── mapper.py        # Maps signal keys to ATT&CK technique IDs
└── tests/
    ├── conftest.py
    ├── test_email_parser.py
    ├── test_url_extractor.py
    ├── test_header_analyzer.py
    ├── test_body_analyzer.py
    ├── test_risk_scorer.py
    ├── test_mitre_mapper.py
    └── test_api.py      # FastAPI TestClient / httpx integration tests
```

- Detection modules (`detection/`) must be **pure functions**: given the same input, return the same output with no side effects (no I/O, no global state mutation).
- Each detection function returns a typed dataclass or Pydantic model, never a raw `dict`.
- The `agents/` orchestrator is the only layer that calls multiple detection modules and assembles the unified result.

### Pydantic Schemas

- Define all API request/response schemas in `app/routes/` or a shared `app/schemas.py`.
- Use `model_config = ConfigDict(str_strip_whitespace=True, frozen=True)` on input schemas to prevent mutation after validation.
- Validate uploaded email content length (reject > 10 MB).

### Database

- Use Python's built-in `sqlite3` module with parameterised queries. No string interpolation into SQL.
- Schema migrations: maintain a versioned `app/migrations/` directory with plain SQL files (`001_initial.sql`, etc.).
- Never store raw email body in plaintext beyond the analysis session unless the user explicitly enables persistence. Store only extracted metadata and the analysis result.

---

## TypeScript / React (Frontend)

### Style & Formatting

- **Formatter:** Prettier (add if absent; config in `frontend/.prettierrc`).
- **Linter:** ESLint with the existing config (`eslint.config.js`). Upgrade to `tseslint.configs.recommendedTypeChecked` before first feature implementation.
- Strict TypeScript: `"strict": true` in `tsconfig.app.json`. The existing config already enforces `noUnusedLocals`, `noUnusedParameters`, and `noFallthroughCasesInSwitch` — keep these.
- No `// @ts-ignore` or `// @ts-expect-error` without a linked issue comment.

### Component Conventions

- One component per file. Filename matches the exported component name (`RiskScoreGauge.tsx`).
- File organisation under `src/`:
  ```
  src/
  ├── components/     # Reusable, domain-agnostic UI pieces
  ├── features/       # Domain feature folders (email/, report/, history/)
  │   └── email/
  │       ├── EmailUploadForm.tsx
  │       └── useEmailAnalysis.ts
  ├── pages/          # Route-level components (thin wrappers over features)
  ├── services/       # api.ts — single Axios instance, typed request functions
  ├── types/          # Shared TypeScript interfaces mirroring backend schemas
  └── hooks/          # Shared custom hooks
  ```
- Custom hooks are prefixed with `use`. Hooks that call the API live in `features/`, not `components/`.
- Props interfaces are named `<ComponentName>Props` and defined in the same file.

### URL and Email Content Rendering

- **Never render an extracted URL as a clickable `<a href>` link.** Display as `<code>` or plain text.
- **Never pass email body HTML to `dangerouslySetInnerHTML`.** Render body as pre-formatted plain text only.
- Sanitise any string from the backend before displaying in the DOM. Use a utility that strips HTML tags.

### State Management

- Local UI state: `useState` / `useReducer`.
- Server state (analysis results, history): React Query or plain `useEffect` with the Axios service layer. Do not introduce Redux unless complexity clearly demands it.

---

## Security Practices

### Input Handling

- Reject email submissions that exceed 10 MB at both the FastAPI layer (request size limit middleware) and the frontend (file input validation before upload).
- Strip null bytes and non-printable control characters from raw email input before parsing.
- URL extraction must use regex against the raw string — never `eval`, `exec`, or dynamic code paths.
- When a URL must be partially resolved for redirect-chain analysis, route it through a dedicated `SafeFetchProxy` class that:
  - Only follows redirects to HTTPS URLs.
  - Caps redirect depth at 5.
  - Has a 5-second timeout.
  - Runs in a sandboxed context with no access to internal network ranges (block RFC 1918 addresses).
  - Is never called from the frontend directly.

### Secrets & Configuration

- API keys, database paths, and allowed origins are environment variables only. Use `python-dotenv` on the backend and Vite's `import.meta.env` on the frontend.
- `.env`, `.env.local`, and `.env.*.local` files are git-ignored. Provide `.env.example` files with placeholder values and no real secrets.
- Never log raw email content, extracted URLs, or API key values at any log level.

### MITRE ATT&CK Integrity

- ATT&CK technique IDs must be validated against the local dataset at mapping time. Any ID not present in `datasets/mitre_attack_enterprise.json` must be rejected with an error, not silently passed through.
- The `evidence` field on every mapping is required and non-empty. A mapping with no evidence string is a schema validation error.

### CORS & API Exposure

- FastAPI CORS middleware: allow only `http://localhost:5173` during development. The production origin is set via the `ALLOWED_ORIGINS` environment variable.
- API routes under `/api/v1/` only. No unauthenticated admin or debug endpoints in production builds.

---

## Testing Requirements

### Backend

- **Coverage target:** ≥ 80% line coverage across `detection/`, `agents/`, and `mitre/`.
- Every detection module has a corresponding test file in `backend/tests/`.
- Tests use fixtures defined in `conftest.py`. Fixture data (sample emails, URL lists) lives in `backend/tests/fixtures/`.
- API tests use FastAPI's `TestClient` (via `httpx`). No live network calls in tests — mock `SafeFetchProxy`.
- Risk scorer tests must verify that the output score is always in [0, 100] and that each signal in the input is reflected in the `signals` list of the result.
- MITRE mapper tests must verify that only IDs present in the local ATT&CK dataset are returned.

### Frontend

- Component tests with Vitest + React Testing Library (add both as dev dependencies).
- Test that extracted URLs are never rendered as anchor elements.
- Test that the risk score display clamps at 0 and 100.
- No snapshot tests as the primary assertion strategy — test behaviour, not markup.

### Running Tests

```bash
# Backend
cd backend
.venv\Scripts\activate        # Windows
pytest tests/ -v --tb=short

# Frontend (once Vitest is added)
cd frontend
npm run test
```

---

## Development Workflow

### Branching

- `main` — production-ready code only.
- `dev` — integration branch; merge feature branches here first.
- Feature branches: `feature/<short-description>` (e.g., `feature/email-parser`).
- Fix branches: `fix/<short-description>`.

### Commit Messages

Follow Conventional Commits:
```
feat(detection): add homoglyph detection to URL extractor
fix(api): return 422 when email body exceeds size limit
test(mitre): add fixture for ATT&CK enterprise JSON
docs: update tech.md with SafeFetchProxy contract
```

### Pre-commit Checklist

- [ ] `ruff check backend/` passes with no errors.
- [ ] `ruff format --check backend/` passes.
- [ ] `cd frontend && npm run lint` passes.
- [ ] `cd frontend && npx tsc --noEmit` passes.
- [ ] `pytest backend/tests/` passes.
- [ ] No `.env` files staged.
- [ ] No hardcoded secrets, localhost URLs, or debug print statements committed.

---

## Missing Project Setup (action items before first feature branch)

The following are absent from the repository and must be created before feature development begins:

| Item | Location | Why |
|------|----------|-----|
| `backend/pyproject.toml` | `backend/` | Ruff config, pytest config, project metadata |
| `backend/requirements.txt` or `pyproject.toml` deps | `backend/` | Reproducible installs; venv alone is not sufficient |
| `backend/app/main.py` | `backend/app/` | FastAPI entry point |
| `backend/app/config.py` | `backend/app/` | Pydantic-settings env loader |
| `backend/.env.example` | `backend/` | Documents required env vars without real values |
| `frontend/.env.example` | `frontend/` | Documents `VITE_API_BASE_URL` |
| `frontend/src/services/api.ts` | `frontend/src/services/` | Centralised Axios instance |
| `frontend/src/types/index.ts` | `frontend/src/types/` | Shared TypeScript types |
| Vite proxy config | `frontend/vite.config.ts` | `/api` → `http://localhost:8000` |
| `datasets/mitre_attack_enterprise.json` | `datasets/` | Local ATT&CK data required for mapper |
| Root `README.md` | `/` | Setup and run instructions |
| Root `.gitignore` | `/` | Covers `.env`, `__pycache__`, `.venv`, `node_modules`, `dist` |
| `backend/tests/conftest.py` | `backend/tests/` | Shared pytest fixtures |
| `backend/tests/fixtures/` | `backend/tests/fixtures/` | Sample `.eml` files and URL lists for tests |
