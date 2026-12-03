# PhishScope AI

**Agentic AI-Powered Phishing Investigation & Threat Intelligence Platform**

PhishScope AI is an evidence-based phishing investigation platform that analyzes suspicious emails and URLs, extracts indicators of compromise (IOCs), evaluates security signals, calculates explainable risk scores, and maps supported findings to the MITRE ATT&CK Enterprise framework.

It combines a multi-agent investigation pipeline with deterministic detection and scoring to help security analysts perform phishing triage more efficiently.

---

## Table of Contents

- [Problem Statement](#-problem-statement)
- [Key Features](#-key-features)
- [How It Works](#-how-it-works)
- [System Architecture](#-system-architecture)
- [Technology Stack](#-technology-stack)
- [Project Structure](#-project-structure)
- [Installation and Setup](#-installation-and-setup)
- [MITRE ATT&CK Dataset](#-mitre-attck-dataset)
- [API Reference](#-api-reference)
- [Risk Assessment](#-risk-assessment)
- [Security and Privacy](#-security-and-privacy)
- [Testing and Quality Checks](#-testing-and-quality-checks)
- [Configuration](#-configuration)
- [Kiro and Development Tools](#-kiro-and-development-tools)
- [Limitations and Future Improvements](#-limitations-and-future-improvements)

---

## 🎯 Problem Statement

Security Operations Center (SOC) analysts frequently spend considerable time manually investigating suspicious emails and URLs.

Common investigation activities include:

- Inspecting email headers and authentication indicators such as SPF, DKIM, and DMARC.
- Extracting suspicious URLs, domains, IP addresses, and email addresses.
- Identifying lookalike domains, homoglyphs, and suspicious top-level domains.
- Detecting social-engineering patterns such as urgency and credential requests.
- Assessing the severity of suspicious activity.
- Mapping observed evidence to established threat frameworks such as MITRE ATT&CK.

PhishScope AI aims to streamline this investigation process through automated evidence extraction, explainable risk assessment, and structured incident reporting.

The platform treats submitted content as untrusted and does not automatically open suspicious URLs.

---

## 🚀 Key Features

### 1. Email and URL Investigation

- Analyze raw RFC 5322 email content.
- Investigate standalone suspicious URLs.
- Extract URLs, domains, IP addresses, and email addresses.
- Inspect email headers and authentication-related indicators.
- Apply input-size limits to submitted content.

### 2. Multi-Agent Investigation Pipeline

Specialized agents handle different stages of an investigation:

- Evidence Analyst
- Threat Intelligence Agent
- MITRE ATT&CK Mapper
- Incident Reporter

An orchestrator coordinates the investigation workflow.

### 3. Explainable Risk Assessment

- Deterministic risk scoring from 0 to 100.
- Weighted security signals.
- Risk classifications: Low, Medium, High, and Critical.
- Verdicts: Benign, Suspicious, Malicious, and Inconclusive.
- Evidence attribution for detected signals.

### 4. MITRE ATT&CK Mapping

Maps supported investigation signals to relevant MITRE ATT&CK Enterprise techniques using a local STIX dataset.

Mappings are only produced when the available evidence supports the association.

### 5. Security Operations Dashboard

The React dashboard provides:

- Email and URL submission.
- Risk score visualization.
- Verdict and severity indicators.
- Security signal breakdowns.
- IOC presentation.
- MITRE ATT&CK technique information.
- Investigation history.
- Detailed investigation reports.

### 6. Investigation History

- Persist investigation reports in SQLite.
- Retrieve previous investigations.
- Browse paginated investigation history.
- View complete reports using their investigation IDs.

---

## 🔄 How It Works

A submitted email or URL moves through the following investigation pipeline.

1. **Evidence Analyst:** Parses submitted content, extracts indicators, and identifies relevant evidence.
2. **Threat Intelligence Agent:** Analyzes extracted URLs and indicators, performs structural checks, and can use configured safe external threat-intelligence lookups.
3. **Detection and Risk Scoring:** Applies specialized detection rules and calculates a deterministic risk score from the collected signals.
4. **MITRE ATT&CK Mapper:** Maps supported signals to relevant techniques using the local MITRE ATT&CK dataset.
5. **Incident Reporter:** Generates the structured investigation report, including the verdict, risk level, score, evidence, IOCs, mappings, and recommended actions.

The orchestrator coordinates these components through a shared investigation context.

**Important:** The investigation agents organize and execute analysis tasks. Risk scoring is performed by the deterministic scoring engine rather than being left to an unconstrained language model.

---

## 🏗️ System Architecture

```mermaid
flowchart TD
    A[User Submission] --> B[React Frontend]
    B --> C[FastAPI Backend]
    C --> D[Investigation Orchestrator]

    D --> E[Evidence Analyst]
    E --> F[Threat Intelligence Agent]
    F --> G[Detection Modules]

    G --> H[Risk Scoring Engine]
    H --> I[MITRE ATT&CK Mapper]
    I --> J[Incident Reporter]

    J --> K[Investigation Result]
    K --> L[SQLite Database]
    K --> M[React Dashboard]
```

### Architecture Documentation

For a more detailed explanation of the system architecture, agent responsibilities, data flow, and database design, see:

- [Architecture Documentation](docs/architecture.md)
- [Security Documentation](docs/security.md)

---

## 🛠️ Technology Stack

| Component | Technologies |
|---|---|
| Frontend | React 19, TypeScript, Vite |
| Styling | Tailwind CSS |
| Visualizations | Recharts |
| Icons | Lucide React |
| Backend | Python 3.12, FastAPI |
| API Validation | Pydantic v2 |
| Database | SQLite using Python's standard `sqlite3` |
| Data Processing | Pandas, NumPy |
| Detection | Python-based detection modules |
| Threat Intelligence | SafeFetchProxy and configurable approved hosts |
| Threat Framework | MITRE ATT&CK Enterprise STIX 2.1 |
| Backend Testing | Pytest, HTTPX |
| Backend Code Quality | Ruff |
| Frontend Testing | Vitest, React Testing Library |
| Frontend Code Quality | ESLint, TypeScript |

---

## 📁 Project Structure

```text
PhishScope-AI/
│
├── .kiro/
│   ├── steering/
│   │   ├── product.md
│   │   ├── tech.md
│   │   └── standards.md
│   │
│   └── specs/
│       └── phishscope-core/
│           ├── requirements.md
│           ├── design.md
│           ├── tasks.md
│           └── tasks.meta.json
│
├── backend/
│   ├── app/
│   │   ├── routes/
│   │   ├── config.py
│   │   ├── db.py
│   │   └── main.py
│   │
│   ├── agents/
│   ├── detection/
│   ├── mitre/
│   ├── tests/
│   ├── .env.example
│   └── requirements.txt
│
├── frontend/
│   ├── public/
│   ├── src/
│   │   ├── components/
│   │   ├── features/
│   │   ├── pages/
│   │   ├── services/
│   │   ├── types/
│   │   └── test/
│   │
│   ├── .env.example
│   └── package.json
│
├── datasets/
│   ├── README.md
│   ├── suspicious_tlds.txt
│   └── homoglyph_map.json
│
├── docs/
│   ├── architecture.md
│   └── security.md
│
├── .gitignore
└── README.md
```

The MITRE ATT&CK STIX dataset is downloaded separately and is not included in the repository.

---

## 💻 Installation and Setup

### Prerequisites

| Software | Recommended Version |
|---|---|
| Python | 3.12 |
| Node.js | 22 LTS |
| npm | 10 or later |
| Git | Latest stable version |

### 1. Clone the Repository

```powershell
git clone https://github.com/DJ0713/PhishScope-AI.git

cd PhishScope-AI
```

### 2. Backend Setup

Navigate to the backend directory:

```powershell
cd backend
```

Create a Python virtual environment:

```powershell
py -3.12 -m venv .venv
```

Activate it:

```powershell
.\.venv\Scripts\Activate.ps1
```

Install dependencies:

```powershell
python -m pip install --upgrade pip

pip install -r requirements.txt
```

Create the environment configuration:

```powershell
Copy-Item .env.example .env
```

Start the FastAPI server:

```powershell
uvicorn app.main:app --reload --port 8000
```

Backend URL:

```text
http://127.0.0.1:8000
```

API documentation, when debug mode is enabled:

```text
http://127.0.0.1:8000/docs
```

### 3. Frontend Setup

Open a second terminal and navigate to the frontend directory:

```powershell
cd C:\PhishScope-AI\frontend
```

Install dependencies:

```powershell
npm install
```

Create the frontend environment configuration:

```powershell
Copy-Item .env.example .env.local
```

Start the development server:

```powershell
npm run dev
```

Frontend URL:

```text
http://localhost:5173
```

The Vite development server proxies API requests to the FastAPI backend at `http://127.0.0.1:8000`.

### 4. Verify Backend Health

Open:

```text
http://127.0.0.1:8000/health
```

The backend health endpoint should return a healthy status.

---

## 🧠 MITRE ATT&CK Dataset

PhishScope AI uses a locally stored MITRE ATT&CK Enterprise STIX 2.1 dataset.

The dataset is used to identify and validate technique information during investigation reporting.

**The dataset is not included in this repository.**

To enable MITRE ATT&CK mapping:

1. Obtain the Enterprise ATT&CK STIX 2.1 dataset from the official MITRE ATT&CK project.
2. Follow the instructions in [`datasets/README.md`](datasets/README.md).
3. Place the downloaded file at the configured dataset path.
4. Restart the backend.

Default expected path:

```text
datasets/mitre_attack_enterprise.json
```

If the dataset is unavailable, the backend can start with MITRE mapping gracefully disabled. Other investigation functionality remains available.

Official resource: [MITRE ATT&CK](https://attack.mitre.org/)

---

## 🔌 API Reference

| Method | Endpoint | Description |
|---|---|---|
| GET | `/` | Root endpoint |
| GET | `/health` | Backend health check |
| POST | `/api/v1/analyze` | Submit an email or URL for investigation |
| GET | `/api/v1/history` | Retrieve paginated investigation history |
| GET | `/api/v1/history/{id}` | Retrieve a specific investigation report |

### Analyze Endpoint

```text
POST /api/v1/analyze
```

Accepts an investigation request containing either:

- `raw_email` — raw email content.
- `url` — a suspicious URL.

Only one input type should be supplied per investigation.

### History Endpoint

```text
GET /api/v1/history?limit=50&offset=0
```

Returns paginated investigation history.

### Retrieve Investigation

```text
GET /api/v1/history/{id}
```

Returns the complete investigation report for the specified ID.

---

## 📊 Risk Assessment

PhishScope AI uses a deterministic weighted scoring system.

Detected security signals contribute weighted values to an overall risk score.

The final score is capped at 100.

| Risk Score | Risk Level |
|---|---|
| 0–24 | Low |
| 25–49 | Medium |
| 50–74 | High |
| 75–100 | Critical |

### Investigation Verdicts

| Verdict | Meaning |
|---|---|
| Benign | Available evidence does not indicate significant malicious activity |
| Suspicious | One or more concerning indicators require further investigation |
| Malicious | Strong evidence supports a malicious classification |
| Inconclusive | Available evidence is insufficient for a reliable classification |

The verdict and risk level are separate outputs. A risk score alone should not be treated as definitive proof of malicious activity.

---

## 🔐 Security and Privacy

Security is a core design consideration because phishing investigations involve potentially malicious and untrusted content.

### Input Protection

- Email input is limited to 10 MB.
- URL input is limited to 2,048 characters.
- Submitted content is treated as untrusted.
- Suspicious URLs are not automatically opened by the browser or backend.

### Safe Fetching

The `SafeFetchProxy` is designed to restrict outbound threat-intelligence requests.

Its protections include:

- Approved-host allowlisting.
- DNS resolution and validation.
- Rejection of private, loopback, link-local, multicast, and other non-public addresses.
- Connecting through validated IP addresses while preserving the original hostname for HTTP Host and TLS SNI.
- Manual redirect handling and validation.
- HTTPS-only requests.
- Response-size and content-type restrictions.

These controls reduce SSRF risks but should not be considered a substitute for independent penetration testing and deployment-level security review.

### Data Privacy

- Raw email bodies are not intentionally persisted in the investigation database.
- Investigation metadata and structured reports are stored in SQLite.
- IOCs are displayed as text rather than automatically clickable links.
- Internal exceptions are logged server-side while API responses use sanitized error messages.

For more information, see [docs/security.md](docs/security.md).

---

## 🧪 Testing and Quality Checks

The project includes backend unit and integration tests, frontend component tests, and code-quality checks.

### Backend

Run tests:

```powershell
cd backend

.\.venv\Scripts\python.exe -m pytest -q
```

Run Ruff:

```powershell
.\.venv\Scripts\ruff.exe check .
```

Check formatting:

```powershell
.\.venv\Scripts\ruff.exe format --check .
```

### Frontend

Run tests:

```powershell
cd frontend

npm test
```

Run ESLint:

```powershell
npm run lint
```

Run TypeScript verification:

```powershell
npx tsc --noEmit
```

Build the production frontend:

```powershell
npm run build
```

### Reported Verification Results

The following results were reported during the project's final regression checks:

| Check | Result |
|---|---:|
| Backend tests | 366 passed |
| Frontend tests | 40 passed |
| Ruff linting | Passed |
| Ruff formatting | Passed |
| ESLint | 0 errors, 0 warnings |
| TypeScript verification | Passed |
| Frontend production build | Passed |

---

## ⚙️ Configuration

Backend configuration is managed through `backend/.env` and environment variables.

| Variable | Default | Purpose |
|---|---|---|
| `DEBUG` | `false` | Enables development/debug features |
| `ALLOWED_ORIGINS` | Local Vite origins | CORS configuration |
| `DATABASE_URL` | `phishscope.db` | SQLite database location |
| `MITRE_ATTACK_PATH` | `../datasets/mitre_attack_enterprise.json` | MITRE dataset location |
| `SUSPICIOUS_TLDS_PATH` | `../datasets/suspicious_tlds.txt` | Suspicious TLD reference file |
| `HOMOGLYPH_MAP_PATH` | `../datasets/homoglyph_map.json` | Homoglyph mapping file |
| `MAX_EMAIL_SIZE_BYTES` | `10485760` | Maximum email input size |
| `SAFE_FETCH_TIMEOUT_SECONDS` | `5.0` | Safe-fetch timeout |
| `SAFE_FETCH_MAX_REDIRECTS` | `5` | Maximum allowed redirect hops |
| `APPROVED_TI_HOSTS` | Empty | Comma-separated approved threat-intelligence hosts |
| `GOOGLE_SAFE_BROWSING_API_KEY` | Empty | Optional Google Safe Browsing API v5 key (non-commercial use only) |
| `URLHAUS_AUTH_KEY` | Empty | Optional abuse.ch URLhaus Auth-Key |
| `PHISHTANK_API_KEY` | Empty | Optional PhishTank API key |
| `OPENPHISH_ENABLED` | `true` | Enable local OpenPhish Community Feed matching (non-commercial use only) |
| `OPENPHISH_FEED_PATH` | `../datasets/openphish_feed.txt` | Path to local OpenPhish plain-text feed |

Refer to `backend/.env.example` for the actual environment configuration template.

### Multi-Source Threat Intelligence

PhishScope AI supports four independent threat-intelligence providers executed by `ThreatIntelAgent`:

1. **Google Safe Browsing v5** (`GET https://safebrowsing.googleapis.com/v5/urls:search`): Optional API-key-based lookup in batches of up to **50 URLs** via `SafeFetchProxy.get()`.
2. **URLhaus (abuse.ch)** (`POST https://urlhaus-api.abuse.ch/v1/url/`): Malware URL intelligence using `SafeFetchProxy.post()` with optional `URLHAUS_AUTH_KEY` (`Auth-Key` header).
3. **PhishTank** (`POST https://checkurl.phishtank.com/checkurl/`): Phishing URL verification using `SafeFetchProxy.post()` with optional `PHISHTANK_API_KEY` (`app_key`).
4. **OpenPhish Community Feed**: Local plain-text feed (`OPENPHISH_FEED_PATH`) loaded at startup for exact URL matching. No automatic network download is performed.

- **Provider Statuses**:
  - `matched`: Confirmed threat-intelligence match (`google_safe_browsing_match`, `urlhaus_match`, `phishtank_match`, `openphish_match`, weight `50`).
  - `no_match`: Provider returned no known threat match — **this does not mean a URL is safe**.
  - `skipped`: Provider disabled or missing required credentials/host allowlist.
  - `failed`: HTTP error, timeout, or invalid response (`external_ti_lookup_failed`, weight `0`) — never treated as a clean result.
  - `unavailable`: Local OpenPhish feed is missing, empty, or unreadable.
- **Safety & Privacy**: Suspicious submitted URLs are **never** automatically visited or opened. Reputation matches alone do **not** establish MITRE ATT&CK techniques.
- **Usage Restrictions**: **Google Safe Browsing** and **OpenPhish Community Feed** are intended for **non-commercial use** only; commercial deployments must evaluate **Google Web Risk** and commercial feed licensing separately. All provider tests use mocked responses.

Do not commit real credentials, API keys, or environment files.

---

## 🧰 Kiro and Development Tools

PhishScope AI was developed using a structured, specification-driven workflow.

### Kiro

Kiro was used during the initial development phase for:

- Project conception and requirements gathering.
- Product, technical, and coding-standard steering documents.
- Architecture and implementation specifications.
- Initial project foundation and Tasks 1–9.

The Kiro steering and specification files are preserved in the repository:

```text
.kiro/
├── steering/
└── specs/
    └── phishscope-core/
```

### Google Antigravity

Google Antigravity was used to continue implementation from Task 10 through Task 32, including:

- Dataset loading and reference-data integration.
- Safe-fetch and SSRF protection implementation.
- Investigation agent development.
- MITRE ATT&CK integration.
- SQLite persistence and FastAPI endpoints.
- React dashboard implementation.
- Frontend testing and regression validation.
- Documentation and final project verification.

This project used both tools at different development stages; it was not developed exclusively using Kiro.

---

## ⚠️ Limitations and Future Improvements

### Current Limitations

- **External Threat Intelligence:** Live external enrichment depends on configured and supported providers, approved hosts, and network availability. The platform should not be assumed to have comprehensive live intelligence coverage by default.
- **MITRE Dataset:** The local Enterprise STIX dataset must be downloaded separately.
- **Attachment Sandboxing:** The current investigation workflow does not provide dynamic malware sandbox detonation.
- **Authentication:** The application is designed for local or controlled SOC environments and does not currently provide a complete multi-user authentication and role-based access-control system.
- **Deployment Security:** Production deployment requires additional security review, infrastructure hardening, and operational monitoring.

### Future Improvements

- Integration with additional threat-intelligence providers.
- Malware attachment analysis and sandbox integration.
- STIX/TAXII import and export.
- SIEM integrations with platforms such as Splunk and Microsoft Sentinel.
- Authentication and role-based access control.
- Advanced investigation analytics and historical threat trends.
- Automated incident report export.

---

## 👨‍💻 Author

**Dhananjay R**

GitHub: [@DJ0713](https://github.com/DJ0713)

Project Repository: [PhishScope AI](https://github.com/DJ0713/PhishScope-AI)

---

## 📄 License

A license has not yet been specified for this repository. All rights remain with the project author unless a license is added.

---

**PhishScope AI — Turning suspicious signals into explainable security investigations.**
