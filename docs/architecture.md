# PhishScope AI — Architecture Documentation

This document describes the design, data flow, component boundaries, and agent pipeline of PhishScope AI.

---

## 1. System Overview

PhishScope AI is an evidence-based phishing triage and threat intelligence platform. It ingests untrusted raw email contents (.eml) or individual URLs, decomposes them across pure-function analyzers and a multi-agent orchestration pipeline, computes deterministic risk scores, matches detected indicators against the MITRE ATT&CK Enterprise Matrix, and persists investigation summaries for SOC analysts.

```
+-----------------------------------------------------------------------------------+
|                                React 19 Frontend                                  |
|  - Submission Form (Mode switch, 10MB / 2048-char limits, file upload / paste)    |
|  - Investigation Report (Verdicts, Risk Gauge, Signals, MITRE Panel, IOC table)    |
|  - History Table (Paginated records, newest-first, link to /history/:id)          |
+-----------------------------------------------------------------------------------+
                                       |
                                HTTP / JSON (Proxy /api)
                                       v
+-----------------------------------------------------------------------------------+
|                                FastAPI Backend                                    |
|  - POST /api/v1/analyze                                                           |
|  - GET  /api/v1/history                                                           |
|  - GET  /api/v1/history/{id}                                                      |
+-----------------------------------------------------------------------------------+
                                       |
                                       v
+-----------------------------------------------------------------------------------+
|                            Investigation Orchestrator                             |
|  Manages InvestigationContext: request, extracted artifacts, signals, IOCs      |
+-----------------------------------------------------------------------------------+
       |                                |                             |
       v                                v                             v
+------------------+          +-------------------+          +------------------+
| Evidence Analyst |          | Threat Intel Agent|          |   MITRE Mapper   |
| Pure-function:   |          | SafeFetchProxy:   |          | Validates against|
| - email_parser   |          | - DNS pinning     |          | local STIX bundle|
| - header_analyzer|          | - RFC 1918 blocks |          | - T1566.001/002  |
| - body_analyzer  |          | - Host allowlist  |          | - T1204.001/002  |
| - url_analyzer   |          | - No open crawls  |          | - Strict evidence|
+------------------+          +-------------------+          +------------------+
       |                                |                             |
       +--------------------------------+-----------------------------+
                                       |
                                       v
                     +------------------------------------+
                     |       Deterministic Scorer         |
                     |  - Signal weights (0 - 100)        |
                     |  - Verdict & Risk Level thresholds |
                     +------------------------------------+
                                       |
                                       v
                     +------------------------------------+
                     |         Incident Reporter          |
                     |  Builds complete InvestigationResult|
                     +------------------------------------+
                                       |
                                       v
                     +------------------------------------+
                     |         SQLite Persistence         |
                     |  Stores metadata & result JSON     |
                     |  (Never stores raw email bodies!)  |
                     +------------------------------------+
```

---

## 2. Agent Responsibilities & Pipeline

Each investigation runs within an isolated `InvestigationContext` instance. Four core agents operate in sequence:

### 1. EvidenceAnalyst
- **Responsibility**: Ingests the untrusted input (raw `.eml` or URL string) and executes pure-function parsers.
- **Components**:
  - `email_parser`: Strips null bytes/control characters, parses RFC 5322 headers, extracts plain text/HTML fallbacks, decodes MIME boundaries, extracts URLs and email addresses.
  - `header_analyzer`: Evaluates SPF/DKIM/DMARC headers, checks `From` display-name spoofing, detects `Reply-To` mismatch, and checks envelope sender discrepancies.
  - `body_analyzer`: Evaluates urgency keywords, financial lure terminology, sensitive data solicitations, and obfuscated content.
  - `url_analyzer`: Parses URLs, detects high-risk TLDs (from `datasets/suspicious_tlds.txt`), flags homoglyphs (from `datasets/homoglyph_map.json`), checks IP literals, subdomain depth, and encoded domain characters.
- **Output**: Populates initial `IndicatorSignal` objects and extracted `Ioc` list in `InvestigationContext`.

### 2. ThreatIntelAgent
- **Responsibility**: Evaluates external threat telemetry and reputation attributes without unrestricted web traversal.
- **Safety**: Utilizes `SafeFetchProxy` (`get()` and `post()`) with DNS pinning, loopback/private/link-local IP filtering (IPv4 RFC 1918 and IPv6), and strict domain allowlisting (`safebrowsing.googleapis.com`, `urlhaus-api.abuse.ch`, `checkurl.phishtank.com` when configured).
- **Multi-Source Provider Adapters (`agents/providers/`)**:
  - **Google Safe Browsing v5**: `GET /v5/urls:search` (max 50 URLs/batch) → `google_safe_browsing_match` (`weight=50`).
  - **URLhaus**: `POST /v1/url/` (form-encoded) → `urlhaus_match` (`weight=50`).
  - **PhishTank**: `POST /checkurl/` (form-encoded, JSON) → `phishtank_match` (`weight=50`).
  - **OpenPhish**: Local feed lookup (`OPENPHISH_FEED_PATH`, no network download) → `openphish_match` (`weight=50`).
  - Each adapter returns a normalized `ProviderResult` (`matched`, `no_match`, `skipped`, `failed`, `unavailable`). Provider failures emit `external_ti_lookup_failed` (`weight=0`) without blocking other providers.
- **Output**: Enriches indicators and emits signals for verified external threats or confirmed malicious infrastructure.

### 3. MitreMapperAgent
- **Responsibility**: Maps fired detection signals to enterprise adversary techniques defined in MITRE ATT&CK.
- **Safety**: Reads strictly from a local STIX 2.1 JSON bundle (`datasets/mitre_attack_enterprise.json`). Emits mappings only when specific technical evidence matches technique definitions (e.g., `T1566.001` Spearphishing Attachment, `T1566.002` Spearphishing Link, `T1204.001` Malicious Link execution). Never hallucinates or invents technique identifiers.

### 4. IncidentReporter
- **Responsibility**: Assembles the findings from `InvestigationContext`.
- **Scoring**: Invokes `calculate_risk_score()` using defined signal weights (capped at 100). Computes verdict (`benign`, `suspicious`, `malicious`, `inconclusive`) and risk level (`low`, `medium`, `high`, `critical`).
- **Sanitization**: Formats the final `InvestigationResult` ensuring all evidence strings are clean and safe for downstream consumption.

---

## 3. Data Storage & Schema Boundaries

- **Database**: SQLite (managed via stdlib `sqlite3` in `app/db.py`).
- **Table**: `investigations`
  - `id` (TEXT, UUID primary key)
  - `analyzed_at` (TEXT, ISO-8601 UTC)
  - `verdict` (TEXT: benign | suspicious | malicious | inconclusive)
  - `risk_level` (TEXT: low | medium | high | critical)
  - `risk_score` (INTEGER: 0 - 100)
  - `confidence` (TEXT: low | medium | high)
  - `ioc_count` (INTEGER)
  - `subject` (TEXT: email subject or target URL)
  - `result_json` (TEXT: complete serialized `InvestigationResult`)
- **Data Minimization**: The raw email body (`raw_email`) is **never stored** in the database. Only extracted metadata and threat findings are retained.

---

## 4. Frontend Architecture

The frontend is built with React 19, TypeScript 5, Vite, and Tailwind CSS.

- **State & Data Fetching**: Centralized in `frontend/src/services/api.ts` utilizing Axios.
- **Routing**: `react-router-dom` v7 handling `/` (Submit), `/history` (Past analyses), and `/history/:id` (Full report view).
- **Presentation**: Dark navy SOC cybersecurity interface designed with accessible contrast, radial risk gauges (Recharts), indicator badges, and defanged IOC tables.
