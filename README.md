# PhishScope AI

[![Backend Tests](https://img.shields.io/badge/backend%20tests-366%20passed-brightgreen)](#running-tests)
[![Frontend Tests](https://img.shields.io/badge/frontend%20tests-40%20passed-brightgreen)](#running-tests)
[![Code Style](https://img.shields.io/badge/code%20style-ruff-000000.svg)](https://github.com/astral-sh/ruff)
[![TypeScript](https://img.shields.io/badge/typescript-5.9-blue.svg)](https://www.typescriptlang.org/)

An evidence-based, agentic phishing investigation and threat intelligence platform. Submit a raw email (`.eml`) or suspicious URL and receive a structured threat triage report with deterministic risk scoring, indicator extraction, and mappings to the [MITRE ATT&CK](https://attack.mitre.org/) Enterprise framework.

---

## 1. Problem Being Solved

Security Operations Center (SOC) analysts and security engineers spend hours every day manually inspecting suspicious emails reported by employees:
- Decoding MIME headers and inspecting DKIM/SPF/DMARC authentication.
- Extracting obfuscated URLs and checking for homoglyphs or malicious top-level domains.
- Evaluating social engineering urgency, credential harvesting, or financial lures.
- Mapping observed adversarial behavior to standardized frameworks like MITRE ATT&CK.

PhishScope AI automates this triage workflow safely, deterministically, and explainably, providing immediate severity verdicts and full evidence attribution without visiting dangerous links or leaking sensitive email data.

---

## 2. Product Overview & Main Capabilities

- **Multi-Vector Analysis**: Analyzes either raw RFC 5322 email text (up to 10 MB) or standalone suspicious URLs (up to 2,048 characters).
- **Multi-Agent Pipeline**: Dedicated agents for Evidence Extraction, Threat Intelligence, MITRE ATT&CK mapping, and Incident Reporting.
- **Explainable Risk Scoring**: Deterministic 0–100 score calculated from weighted signals, categorized into standard risk levels (`low`, `medium`, `high`, `critical`) and clear verdicts (`benign`, `suspicious`, `malicious`, `inconclusive`).
- **ATT&CK Enterprise Mapping**: Maps detected indicators to MITRE adversary techniques (e.g. `T1566.001`, `T1566.002`, `T1204.001`) backed by technical evidence.
- **SOC-Ready Dashboard**: Professional dark navy cybersecurity interface featuring radial score gauges, signal breakdown tables, defanged IOC lists, and searchable investigation history.
- **Strict Isolation & Privacy**: Submitted emails are parsed with null-byte/control-character sanitization; raw email bodies are never persisted in the database.

---

## 3. Architecture & Tech Stack

| Tier | Technologies |
|------|-------------|
| **Frontend** | React 19, TypeScript 5.9, Vite 8, Tailwind CSS, Recharts, Lucide Icons |
| **Frontend Testing** | Vitest, React Testing Library, `@testing-library/jest-dom`, jsdom |
| **Backend** | Python 3.12, FastAPI, Pydantic v2, SQLite (stdlib `sqlite3`) |
| **Backend Quality** | Pytest, anyio, HTTPX, Ruff (linter & code formatter) |
| **Threat Intel** | `SafeFetchProxy` (SSRF protections, DNS pinning, private IP rejection) |
| **Datasets** | MITRE ATT&CK STIX 2.1 JSON, suspicious TLD reference lists, homoglyph map |

For a comprehensive breakdown of the pipeline and data flow, see [Architecture Documentation](docs/architecture.md).

---

## 4. Multi-Agent Pipeline

The core investigation pipeline runs four specialized agents coordinated by the `Orchestrator`:

1. **EvidenceAnalyst**: Runs pure-function parsers over email headers, body content, and URLs to identify spoofing, authentication failures (SPF/DKIM/DMARC), urgency language, lookalike domains, and IP literals.
2. **ThreatIntelAgent**: Enriches indicators and verifies external endpoints safely via `SafeFetchProxy` without performing open web crawls.
3. **MitreMapperAgent**: Evaluates detected signals against the local MITRE ATT&CK Enterprise STIX dataset to assign relevant technique and tactic mappings.
4. **IncidentReporter**: Computes final risk scores and verdicts, structures extracted IOCs, and generates the final sanitized `InvestigationResult`.

---

## 5. Security & Privacy Design

- **Safe Handling of Untrusted Input**: Submitted payloads are treated as adversarial. The browser UI renders all IOCs in `<code>` blocks without clickable `<a href>` links.
- **SSRF Protection (`SafeFetchProxy`)**: Enforces DNS pinning to prevent TOCTOU DNS rebinding, strips IPv6 scope IDs, and blocks all RFC 1918, loopback, multicast, and link-local IP addresses.
- **Zero Raw Email Storage**: The SQLite database records investigation metadata, verdicts, signals, and IOCs, but **never stores raw email bodies**.
- **Sanitized Errors**: The API returns generic, sanitized error messages on HTTP 500, preventing internal stack traces or paths from leaking to users.

For complete details, see [Security Architecture](docs/security.md).

---

## 6. Installation & Setup

### Prerequisites

| Tool | Minimum Version |
|------|-----------------|
| Python | 3.12+ |
| Node.js | 20 LTS+ |
| npm | 10+ |

### 1. Backend Setup

```powershell
cd C:\PhishScope-AI\backend

# Create and activate virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# Install backend dependencies
pip install -r requirements.txt

# Create .env configuration
copy .env.example .env

# Start FastAPI server
uvicorn app.main:app --reload --port 8000
```

The backend API will be available at `http://127.0.0.1:8000`.  
Interactive Swagger documentation (when `DEBUG=true`): `http://127.0.0.1:8000/docs`.

### 2. Frontend Setup

```powershell
cd C:\PhishScope-AI\frontend

# Install dependencies
npm install

# Configure environment
copy .env.example .env.local

# Start Vite development server
npm run dev
```

The dashboard will be available at `http://localhost:5173`.  
Requests to `/api/*` are automatically proxied by Vite to `http://127.0.0.1:8000`.

### 3. MITRE ATT&CK Dataset

The backend loads MITRE ATT&CK Enterprise techniques from a local STIX JSON file.  
Download instructions are located in [`datasets/README.md`](datasets/README.md). If the dataset file is omitted, the application operates normally with MITRE mapping gracefully disabled.

---

## 7. Running Tests

### Backend Tests & Linting

```powershell
cd C:\PhishScope-AI\backend

# Run complete pytest suite
.\.venv\Scripts\python.exe -m pytest -v

# Run Ruff linter and format check
.\.venv\Scripts\ruff.exe check .
.\.venv\Scripts\ruff.exe format --check .
```

### Frontend Tests & Linting

```powershell
cd C:\PhishScope-AI\frontend

# Run component test suites
npm test

# Run ESLint and TypeScript check
npm run lint
npx tsc --noEmit

# Verify production build
npm run build
```

---

## 8. API Reference

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/health` | Health check and dataset readiness status. |
| `POST` | `/api/v1/analyze` | Submit raw email (`raw_email`) or URL (`url`) for investigation. |
| `GET` | `/api/v1/history` | Retrieve paginated past investigations (`limit`, `offset`). |
| `GET` | `/api/v1/history/{id}` | Retrieve complete investigation report by UUID. |

---

## 9. Configuration Variables

Backend configuration is loaded via `app/config.py` from `.env` or system environment variables:

| Variable | Default | Purpose |
|----------|---------|---------|
| `DEBUG` | `false` | Enables debug mode and Swagger/OpenAPI documentation. |
| `ALLOWED_ORIGINS` | `http://localhost:5173,http://127.0.0.1:5173` | Allowed CORS origins for the API. |
| `DATABASE_URL` | `phishscope.db` | Path to the SQLite database file. |
| `MITRE_ATTACK_PATH` | `../datasets/mitre_attack_enterprise.json` | Path to the MITRE ATT&CK Enterprise STIX JSON file. |
| `SUSPICIOUS_TLDS_PATH` | `../datasets/suspicious_tlds.txt` | Path to high-risk TLD list. |
| `HOMOGLYPH_MAP_PATH` | `../datasets/homoglyph_map.json` | Path to unicode homoglyph character mapping. |
| `MAX_EMAIL_SIZE_BYTES` | `10485760` (10 MB) | Maximum permitted raw email payload size. |
| `SAFE_FETCH_TIMEOUT_SECONDS` | `5.0` | Timeout for threat intelligence outbound checks. |
| `SAFE_FETCH_MAX_REDIRECTS` | `5` | Maximum redirect hops for SafeFetchProxy. |
| `APPROVED_TI_HOSTS` | `""` (empty) | Comma-separated list of permitted outbound TI hosts. |
| `VIRUSTOTAL_API_KEY` | `""` | Optional VirusTotal API key (stretch goal). |
| `ABUSEIPDB_API_KEY` | `""` | Optional AbuseIPDB API key (stretch goal). |

---

## 10. Dashboard Screenshots

*Placeholder section: Add production screenshots when deployed.*

| View | Description | Preview |
|------|-------------|---------|
| **Investigation Submission** | Email (.eml upload/paste) and URL submission mode with client-side validation | *[Screenshot Placeholder: Investigate View]* |
| **Threat Report** | Radial risk gauge, verdict badge, MITRE ATT&CK technique cards, and signals | *[Screenshot Placeholder: Report View]* |
| **Investigation History** | SOC-style paginated investigation history table with quick filters and links | *[Screenshot Placeholder: History View]* |

---

## 11. Project History & Tool Contributions

PhishScope AI was designed and developed across distinct phases:

- **Kiro**: Used during initial project conception for steering, technical specifications, project structure, coding standards, and Phase 1–2 foundation (Tasks 1 through 9). The foundational steering documents are preserved in [`.kiro/steering/`](.kiro/steering/) and the task specifications in [`.kiro/specs/phishscope-core/`](.kiro/specs/phishscope-core/).
- **Antigravity**: Used for subsequent implementation from Task 10 onward, including dataset loaders, `SafeFetchProxy` SSRF protections, multi-agent pipeline implementation (Context, Evidence Analyst, Threat Intel, MITRE Mapper, Incident Reporter, Orchestrator), SQLite persistence layer, FastAPI API endpoints, React 19 frontend components, Vitest test suites, and regression validation.

---

## 12. Current Limitations & Future Improvements

- **Attachment Sandboxing**: PhishScope AI extracts attachment metadata (filenames, extensions, hashes) but does not execute dynamic sandbox detonations.
- **External Threat Intel**: External API keys (`VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`) are optional; live queries require operator configuration and network connectivity to approved hosts.
- **Multi-Tenant Authentication**: The current platform is designed for single-tenant local/SOC intranet deployments; it does not include multi-user RBAC or OAuth2 authentication.
- **Future Enhancements**: Automated YARA rule generation from detected IOCs, export to STIX/TAXII formats, and direct webhook integrations for SIEM platforms (Splunk, Microsoft Sentinel).
