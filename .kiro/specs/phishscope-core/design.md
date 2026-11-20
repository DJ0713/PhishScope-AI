# PhishScope AI — Technical Design

## 1. Architecture Overview

PhishScope AI uses a layered architecture where each layer has a single, well-defined responsibility. The frontend never touches raw analysis logic; the API boundary validates and sanitises all input; detection modules are stateless pure functions; agents orchestrate those functions; the risk scorer is a deterministic service called directly by the orchestrator (not an agent); the mapper and reporter are agents.

```
┌─────────────────────────────────────────┐
│  React Frontend (Vite + TypeScript)     │
│  Input form │ Report view │ History     │
└────────────────────┬────────────────────┘
                     │  HTTP (Vite proxy → /api)
┌────────────────────▼────────────────────┐
│  FastAPI  (app/)                        │
│  Routes: POST /api/v1/analyze           │
│           GET  /api/v1/history          │
│           GET  /api/v1/history/{id}     │
│  Schemas │ Config │ DB │ Error handling │
└────────────────────┬────────────────────┘
                     │
┌────────────────────▼────────────────────┐
│  Orchestrator  (agents/orchestrator.py) │
│  Sequences agents and services;         │
│  calls RiskScorer directly as a service │
└──┬──────┬──────┬──────┬────────────────┘
   │      │      │      │
   ▼      ▼      ▼      ▼
Evidence  Threat  MITRE  Incident       RiskScorer
Analyst   Intel   Mapper Reporter  ←── (detection/,
(agents/) (agents/)(agents/)(agents/)   called by
                                        orchestrator)
   │      │
   │      └── SafeFetchProxy (detection/safe_fetch.py)
   │               ↓ approved TI hosts only
   │           [External TI APIs]
   │
   └──────────────────────────────────────
                │
   ┌────────────▼────────────┐
   │  Detection modules      │
   │  (detection/)           │
   │  Pure functions, no I/O │
   └────────────┬────────────┘
                │
   ┌────────────▼────────────┐
   │  Reference data         │
   │  (datasets/)            │
   │  ATT&CK JSON, TLD list, │
   │  homoglyph map          │
   └─────────────────────────┘
                │
   ┌────────────▼────────────┐
   │  SQLite  (app/db.py)    │
   │  Investigations table   │
   └─────────────────────────┘
```

---

## 2. Backend Module Design

### 2.1 `app/` — FastAPI application

#### `app/main.py` (existing)
App factory, lifespan hooks, CORS middleware, and meta routes (`/`, `/health`). Feature routes are registered here via `include_router`.

#### `app/config.py` (existing)
Singleton `Settings` object loaded from `.env`. All paths, limits, and keys read from environment variables. Adds `APPROVED_TI_HOSTS` (comma-separated list) for SafeFetchProxy allowlist.

#### `app/schemas.py` (new)
All Pydantic v2 request/response models. No models defined elsewhere.

```python
class AnalysisRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, frozen=True)
    raw_email: str | None = None
    url: str | None = None
    # Validators: exactly one of raw_email/url must be non-None;
    # raw_email ≤ 10 MB; url ≤ 2048 chars

class Signal(BaseModel):
    id: str
    label: str
    weight: int           # points contributed to raw score
    evidence: str         # non-empty: specific text from the input

class MitreMapping(BaseModel):
    technique_id: str     # validated against local dataset
    technique_name: str
    tactic: str
    evidence: str         # non-empty

# Ioc is also defined as a frozen dataclass in detection/models.py for internal use.
# This Pydantic version is used only for serialisation in API responses.
class Ioc(BaseModel):
    type: Literal["url","domain","email_address","ip_address","hash"]
    value: str

class InvestigationResult(BaseModel):
    id: str                  # UUID4
    analyzed_at: str         # ISO-8601
    verdict: Literal["benign","suspicious","malicious","inconclusive"]
    risk_level: Literal["low","medium","high","critical"]
    confidence: Literal["low","medium","high"]
    risk_score: int          # 0–100
    signals: list[Signal]
    mitre_mappings: list[MitreMapping]
    iocs: list[Ioc]
    summary: str
    recommended_actions: list[str]

class HistoryEntry(BaseModel):
    id: str
    analyzed_at: str
    verdict: Literal["benign","suspicious","malicious","inconclusive"]
    risk_level: Literal["low","medium","high","critical"]
    risk_score: int
    subject: str             # truncated email subject or submitted URL
```

**Verdict vs risk_level semantics:**

| Field | Type | Meaning |
|-------|------|---------|
| `risk_score` | int 0–100 | Raw weighted signal sum, clamped |
| `risk_level` | low/medium/high/critical | Magnitude band derived from score thresholds |
| `verdict` | benign/suspicious/malicious/inconclusive | Investigative conclusion considering score, signal types, and confidence |

Verdict derivation rules (applied by `detection/risk_scorer.py`):
- `confidence == low` (0 signals) → `verdict = inconclusive`
- `risk_score <= 14` and no high-weight signals → `verdict = benign`
- `risk_score 15–49` or signals present but mixed → `verdict = suspicious`
- `risk_score >= 50` and at least one high-weight signal confirmed → `verdict = malicious`
- Signal evidence is insufficient or confidence is low → `verdict = inconclusive`

#### `app/db.py` (new)
SQLite connection management and schema setup. Uses `sqlite3` from stdlib only.

```sql
CREATE TABLE IF NOT EXISTS investigations (
    id          TEXT PRIMARY KEY,
    analyzed_at TEXT NOT NULL,
    verdict     TEXT NOT NULL,
    risk_level  TEXT NOT NULL,
    risk_score  INTEGER NOT NULL,
    confidence  TEXT NOT NULL,
    ioc_count   INTEGER NOT NULL,
    subject     TEXT NOT NULL,
    result_json TEXT NOT NULL   -- full InvestigationResult JSON
);
```

All queries use `?` parameter placeholders. The database file path comes from `settings.database_path`. The module exposes: `init_db()` (called from lifespan), `save_investigation(result, subject)`, `get_history(limit, offset)`, `get_investigation_by_id(id)`.

#### `app/routes/analyze.py` (new)
Single route: `POST /api/v1/analyze`. Validates input via `AnalysisRequest` schema, calls `orchestrator.run(request)`, persists to DB, returns `InvestigationResult`.

#### `app/routes/history.py` (new)
Two routes: `GET /api/v1/history` (paginated list) and `GET /api/v1/history/{id}` (full result).

---

### 2.2 `detection/` — Pure-function analysis modules

Each module exposes one or more functions that take typed inputs and return typed dataclass/Pydantic outputs. No I/O, no global state, deterministic. The exception is `SafeFetchProxy`, which manages controlled outbound HTTP but enforces strict security constraints.

#### `detection/models.py`
Shared dataclasses used across detection modules.

```python
@dataclass(frozen=True)
class ExtractedEmail:
    sender: str
    reply_to: str | None
    recipients: list[str]
    subject: str
    date: str
    message_id: str
    headers: dict[str, str]
    body_text: str
    body_html: str | None
    urls: list[str]
    domains: list[str]
    ip_addresses: list[str]
    email_addresses: list[str]
    spf_header: str | None
    dkim_header: str | None
    dmarc_header: str | None

@dataclass(frozen=True)
class ParsedUrl:
    raw: str
    scheme: str
    registrable_domain: str
    full_host: str
    path: str
    query: str
    has_homoglyph: bool
    has_high_risk_tld: bool
    has_ip_literal: bool
    subdomain_count: int
    has_encoded_domain: bool

@dataclass(frozen=True)
class IndicatorSignal:
    id: str
    label: str
    weight: int
    evidence: str

@dataclass(frozen=True)
class Ioc:
    type: str   # "url" | "domain" | "email_address" | "ip_address" | "hash"
    value: str

@dataclass(frozen=True)
class ScoreResult:
    risk_score: int
    risk_level: Literal["low","medium","high","critical"]
    verdict: Literal["benign","suspicious","malicious","inconclusive"]
    confidence: Literal["low","medium","high"]
```

#### `detection/email_parser.py`
`parse_email(raw: str) -> ExtractedEmail`  
Uses Python stdlib `email` module. Sanitises control characters. Extracts all structured fields. Calls `url_extractor` for URL list.

#### `detection/url_extractor.py`
`extract_urls(text: str) -> list[str]`  
Regex-based. No network calls. Returns deduplicated raw URL strings.

`parse_url(url: str, tld_list: frozenset[str], homoglyph_map: dict[str, str]) -> ParsedUrl`  
Pure structural analysis using `urllib.parse`. Detects homoglyphs via character-by-character map lookup. Checks TLD against reference set.

#### `detection/header_analyzer.py`
`analyze_headers(email: ExtractedEmail) -> list[IndicatorSignal]`  
Checks: Reply-To mismatch, From display name vs domain, SPF/DKIM/DMARC absence, envelope-from vs From mismatch.

#### `detection/body_analyzer.py`
`analyze_body(email: ExtractedEmail) -> list[IndicatorSignal]`  
Checks: urgency keywords, credential/payment requests, URL count per domain.

#### `detection/url_analyzer.py`
`analyze_url(parsed: ParsedUrl) -> list[IndicatorSignal]`  
Checks: HTTP scheme, subdomain depth, homoglyphs, high-risk TLD, IP literal, encoded domain chars.

#### `detection/risk_scorer.py`
```python
def score(signals: list[IndicatorSignal]) -> ScoreResult
```
Called directly by the orchestrator — not wrapped in an agent class. Computes the weighted sum of all signals, clamps to [0, 100], derives `risk_level` from score thresholds, derives `verdict` from score + signal type composition, and derives `confidence` from signal count. All logic is deterministic and has no side effects.

Scoring rules:
- `risk_score` = `min(100, sum(s.weight for s in signals))`
- `confidence`: 0 signals → `low`; 1–2 signals → `medium`; ≥ 3 signals → `high`
- `risk_level`: 0–24 → `low`; 25–49 → `medium`; 50–74 → `high`; 75–100 → `critical`
- `verdict`:
  - `confidence == low` → `inconclusive`
  - `risk_score <= 14` and no signal with `weight >= 20` → `benign`
  - `risk_score >= 50` and at least one signal with `weight >= 20` → `malicious`
  - `risk_score 15–49` and any signals present → `suspicious`
  - Otherwise → `inconclusive`#### `detection/safe_fetch.py`
`SafeFetchProxy` — the sole authorised gateway for all outbound HTTP from backend code.

```python
class SafeFetchProxy:
    def __init__(
        self,
        approved_hosts: frozenset[str],
        timeout_seconds: float = 5.0,
        max_redirects: int = 5,
        max_response_bytes: int = 5 * 1024 * 1024,
    ) -> None: ...

    def get(self, url: str, *, headers: dict[str, str] | None = None) -> SafeFetchResponse: ...
```

**Security contract (all enforced before any connection is made):**

1. **Host allowlist:** The target hostname must be in `approved_hosts`. Reject immediately if not.
2. **DNS pre-resolution and IP blocking:** Resolve the hostname using `socket.getaddrinfo` and check every returned IP against blocked ranges *before* connecting. Connect immediately using the pre-resolved IP — no subsequent re-resolution — to prevent DNS rebinding. Blocked ranges:
   - RFC 1918: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
   - Loopback: 127.0.0.0/8, ::1
   - Link-local: 169.254.0.0/16, fe80::/10
   - IPv6 unique-local: fc00::/7
   - Other non-routable: 0.0.0.0/8, 100.64.0.0/10 (CGNAT), 192.0.0.0/24, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 240.0.0.0/4
3. **Scheme enforcement:** Only `https://` is allowed. Reject `http://` before connection.
4. **Redirect handling:** Each redirect destination is re-validated against steps 1–3 before following: the redirect hostname must be on `approved_hosts`, scheme must be `https`, and resolved IP must not be in any blocked range. HTTPS → HTTP downgrades are rejected.
5. **Redirect depth:** Abort after 5 redirects.
6. **Timeout:** 5-second combined connect + read timeout.
7. **Response size:** Read at most 5 MB. Abort and raise `SafeFetchError` if exceeded.
8. **Content-Type filtering:** Accept only `application/json` and `text/plain`. Reject all other types.

```python
@dataclass(frozen=True)
class SafeFetchResponse:
    status_code: int
    content_type: str
    body: str           # decoded text; never bytes exposed to callers

class SafeFetchError(Exception):
    """Raised for any security violation or fetch failure."""
```

**Usage restriction:** `SafeFetchProxy` must only be called with URLs constructed from approved-host constants, never with URLs derived from submitted email or URL content. The `ThreatIntelAgent` constructs request URLs using only the extracted indicator value as a query parameter appended to a hardcoded approved base URL.

---

### 2.3 `agents/` — Investigation agents

Agents call detection modules and return structured results. They carry no persistent state; each is a plain Python class instantiated per investigation run. The risk scorer is **not** an agent — it is called directly by the orchestrator between ThreatIntelAgent and MitreMapperAgent.

#### `agents/base.py`
```python
class BaseAgent:
    name: str
    def run(self, context: InvestigationContext) -> InvestigationContext: ...
```

#### `agents/context.py`
```python
# All types imported from detection/models — agents do not import from app/
@dataclass
class InvestigationContext:
    request: AnalysisRequest
    extracted_email: ExtractedEmail | None = None
    raw_urls: list[str] = field(default_factory=list)        # populated by EvidenceAnalyst
    parsed_urls: list[ParsedUrl] = field(default_factory=list) # populated by ThreatIntelAgent
    signals: list[IndicatorSignal] = field(default_factory=list)
    iocs: list[Ioc] = field(default_factory=list)        # detection.models.Ioc dataclass
    score_result: ScoreResult | None = None               # populated by orchestrator after scoring
    mitre_mappings: list[MitreMapping] = field(default_factory=list)
    result: InvestigationResult | None = None
```

#### `agents/evidence_analyst.py`
Calls `email_parser` or `url_extractor` depending on submission type. Populates `context.extracted_email`, `context.parsed_urls`, `context.iocs`.

#### `agents/threat_intel.py`
Checks extracted indicators against local reference data (TLD list, homoglyph map, known-bad wordlist). Appends relevant signals to `context.signals`. When external lookups are configured, routes them through an injected `SafeFetchProxy` instance to approved destinations only — never to submitted URLs or extracted URLs.

#### `agents/mitre_mapper.py`
Loads the in-memory ATT&CK dataset (injected at construction from `app/main.py` lifespan). Maps `context.signals` to technique IDs. Validates each ID. Populates `context.mitre_mappings`.

#### `agents/incident_reporter.py`
Builds the final `InvestigationResult` from `context`. Generates `summary` text from verdict, risk_level, and top signals. Builds `recommended_actions` list from verdict and risk_level.

#### `agents/orchestrator.py`
```python
class Orchestrator:
    def __init__(
        self,
        attack_data: dict,
        tld_list: frozenset[str],
        homoglyph_map: dict[str, str],
        safe_fetch_proxy: SafeFetchProxy | None,
    ) -> None: ...

    def run(self, request: AnalysisRequest) -> InvestigationResult:
        ctx = InvestigationContext(request=request)

        # Step 1 — Evidence extraction (agent): raw URL strings extracted here
        ctx = EvidenceAnalyst().run(ctx)

        # Step 2 — Threat intelligence enrichment (agent):
        #   parse_url() called here (requires tld_list + homoglyph_map);
        #   structural signals appended to ctx.signals
        ctx = ThreatIntelAgent(
            self._tld_list, self._homoglyph_map, self._safe_fetch_proxy
        ).run(ctx)

        # Step 3 — Remaining detection + risk scoring (deterministic service, not an agent):
        #   header_analyzer, body_analyzer, url_analyzer called by orchestrator;
        #   all signals (from steps 2 and 3) passed to risk_scorer.score()
        all_signals = list(ctx.signals)
        if ctx.extracted_email:
            all_signals += header_analyzer.analyze_headers(ctx.extracted_email)
            all_signals += body_analyzer.analyze_body(ctx.extracted_email)
        for parsed_url in ctx.parsed_urls:
            all_signals += url_analyzer.analyze_url(parsed_url)
        ctx.signals = all_signals
        ctx.score_result = risk_scorer.score(ctx.signals)

        # Step 4 — MITRE mapping (agent)
        ctx = MitreMapperAgent(self._attack_data).run(ctx)

        # Step 5 — Report assembly (agent)
        ctx = IncidentReporter().run(ctx)

        return ctx.result
```

The orchestrator is instantiated once at app startup (in lifespan) and injected into the route handler via FastAPI dependency injection.

---

### 2.4 `mitre/` — ATT&CK dataset access

#### `mitre/loader.py`
`load_attack_data(path: Path) -> dict`  
Reads and parses the local ATT&CK Enterprise JSON. Builds an index of `technique_id → {name, tactic, description}`. Returns an empty dict if the file is absent; callers check for empty dict and produce no mappings.

#### `mitre/mapper.py`
`SIGNAL_TO_TECHNIQUES: dict[str, list[str]]`  
Static mapping from signal IDs to ATT&CK technique IDs. Example:
```python
SIGNAL_TO_TECHNIQUES = {
    "reply_to_mismatch":        ["T1566.001", "T1566.002"],
    "homoglyph_domain":         ["T1566.002", "T1036.005"],
    "credential_request_body":  ["T1598.003"],
    "ip_literal_url":           ["T1566.002"],
    "urgency_language":         ["T1566.001"],
    "high_risk_tld":            ["T1566.002"],
}
```

`map_signals(signals, attack_index) -> list[MitreMapping]`  
Looks up each signal ID in the static map, validates each technique ID against `attack_index`, and returns only validated mappings. Never returns an ID not present in the index.

---

### 2.5 Reference data (`datasets/`)

| File | Used by | Notes |
|------|---------|-------|
| `mitre_attack_enterprise.json` | `mitre/loader.py` | Manual download; see `datasets/README.md` |
| `suspicious_tlds.txt` | `detection/url_extractor.py` | One TLD per line, no leading dot |
| `homoglyph_map.json` | `detection/url_extractor.py` | `{"а": "a", "о": "o", ...}` Unicode confusables |
| `phishing_keywords.txt` | `detection/body_analyzer.py` | Urgency and credential-request terms |

The TLD list, homoglyph map, and keyword list are bundled in the repository. They are loaded once at startup and cached in memory.

---

## 3. Frontend Design

### 3.1 Route structure

```
/               → InvestigatePage   (submission form + live result)
/history        → HistoryPage       (paginated list of past investigations)
/history/:id    → ReportPage        (full stored report)
```

React Router v7. Each route is a thin page component that delegates to feature components.

### 3.2 Component hierarchy

```
App
├── Layout (nav bar, page wrapper)
├── InvestigatePage
│   ├── SubmissionForm
│   │   ├── EmailInput (textarea)
│   │   └── UrlInput (text input)
│   └── InvestigationReport (shown after submission)
│       ├── VerdictBadge        ← benign/suspicious/malicious/inconclusive
│       ├── RiskLevelBadge      ← low/medium/high/critical
│       ├── RiskScoreGauge      ← Recharts, 0–100
│       ├── SignalList
│       │   └── SignalRow (label, weight bar, evidence text)
│       ├── MitrePanel
│       │   └── TechniqueChip (ID badge + name + tactic)
│       ├── IocList
│       │   └── IocRow (type badge + plain-text value, never <a href>)
│       └── RecommendedActions
├── HistoryPage
│   └── HistoryTable
│       └── HistoryRow (verdict, risk_level, score, subject, timestamp)
└── ReportPage
    └── InvestigationReport (same component, hydrated from API)
```

### 3.3 State management

- Submission form: `useState` for input mode and text value.
- Active investigation result: `useState` in `InvestigatePage`; populated by `analyzeSubmission()` from `services/api.ts`.
- History list: local `useEffect` + `useState`; fetched via `getHistory()`.
- No global state manager (Redux etc.) required for MVP.

### 3.4 Frontend TypeScript types

```typescript
export type Verdict = 'benign' | 'suspicious' | 'malicious' | 'inconclusive'
export type RiskLevel = 'low' | 'medium' | 'high' | 'critical'
export type Confidence = 'low' | 'medium' | 'high'

export interface InvestigationResult {
  id: string
  analyzed_at: string
  verdict: Verdict
  risk_level: RiskLevel
  confidence: Confidence
  risk_score: number          // 0–100
  signals: Signal[]
  mitre_mappings: MitreMapping[]
  iocs: Ioc[]
  summary: string
  recommended_actions: string[]
}

export interface HistoryEntry {
  id: string
  analyzed_at: string
  verdict: Verdict
  risk_level: RiskLevel
  risk_score: number
  subject: string
}
```

The existing `frontend/src/types/index.ts` will be updated in task 3 to match these definitions.

### 3.5 Security constraints in the UI

- IOC `value` fields are displayed inside `<code>` elements, never `<a href>`.
- Email body displayed inside `<pre>` with `textContent` assignment, never `innerHTML`.
- All string values from the API are treated as plain text. A `sanitizeText(s: string)` utility strips HTML tags before any display.
- The submission form enforces a 10 MB limit on email input length client-side before the API call is made.

---

## 4. Data Flow — End-to-End

```
User pastes email
      │
      ▼
SubmissionForm validates (non-empty, ≤ 10 MB)
      │  POST /api/v1/analyze  { raw_email: "..." }
      ▼
FastAPI: AnalysisRequest validated by Pydantic
  → reject if oversized, missing, or both fields present
      │
      ▼
Orchestrator.run(request)
  │
  ├─ Step 1: EvidenceAnalyst (agent)
  │    └─ email_parser.parse_email()
  │         ├─ stdlib email.message_from_string()
  │         ├─ sanitise control chars
  │         ├─ url_extractor.extract_urls(body) → ctx.raw_urls (raw strings)
  │         └─ returns ExtractedEmail → ctx.extracted_email
  │              ctx.iocs populated from addresses, domains, IPs, raw URLs
  │
  ├─ Step 2: ThreatIntelAgent (agent)
  │    ├─ url_extractor.parse_url(raw, tld_list, homoglyph_map) per ctx.raw_urls
  │    │       → ctx.parsed_urls (list[ParsedUrl])
  │    ├─ check local TLD list, homoglyph map → structural signals
  │    ├─ [optional] SafeFetchProxy → approved TI API only
  │    │       ↑ never called with submitted URLs; uses hardcoded approved base URL
  │    └─ appends IndicatorSignals to ctx.signals
  │
  ├─ Step 3: Detection modules + risk_scorer.score()  ← service call, not agent
  │    │  (called directly by orchestrator)
  │    ├─ header_analyzer.analyze_headers(ctx.extracted_email)  → signals
  │    ├─ body_analyzer.analyze_body(ctx.extracted_email)       → signals
  │    ├─ url_analyzer.analyze_url() per ctx.parsed_urls        → signals
  │    ├─ all_signals = ctx.signals (from step 2) + above signals
  │    ├─ risk_scorer.score(all_signals) → ScoreResult
  │    │       derives: risk_score (0–100), risk_level, verdict, confidence
  │    └─ writes ScoreResult → ctx.score_result; ctx.signals = all_signals
  │
  ├─ Step 4: MitreMapperAgent (agent)
  │    ├─ mitre/mapper.map_signals(ctx.signals, attack_index)
  │    └─ writes validated mappings → ctx.mitre_mappings
  │
  └─ Step 5: IncidentReporter (agent)
       ├─ builds InvestigationResult from ctx
       └─ generates summary + recommended_actions
      │
      ▼
app/db.py: save_investigation(result, subject)   ← stores metadata + JSON
      │
      ▼
JSON response → React → InvestigationReport rendered
```

---

## 5. API Endpoints

| Method | Path | Request | Response | Notes |
|--------|------|---------|----------|-------|
| POST | /api/v1/analyze | `AnalysisRequest` | `InvestigationResult` | 422 on bad input, 500 on pipeline error |
| GET | /api/v1/history | `?limit=50&offset=0` | `list[HistoryEntry]` | Newest first |
| GET | /api/v1/history/{id} | — | `InvestigationResult` | 404 if unknown |
| GET | /health | — | `{status, service, version}` | Existing; must not change |
| GET | / | — | `{service, version, docs}` | Existing; must not change |

---

## 6. Error Handling

| Scenario | Backend response | Frontend behaviour |
|----------|-----------------|-------------------|
| Input validation failure | HTTP 422, `{detail: "..."}` | Show inline form error |
| Oversized input | HTTP 422 | Show size limit message |
| Analysis pipeline error | HTTP 500, sanitised `{detail: "..."}` | Show generic error banner |
| ATT&CK dataset absent | Partial result (empty `mitre_mappings`) | Show "MITRE data unavailable" notice |
| DB write failure | HTTP 500 | Show error banner; do not show partial result |
| History ID not found | HTTP 404 | Redirect to history list with toast |
| SafeFetchProxy blocked (SSRF attempt) | Logged server-side; TI agent records "lookup failed" | No user-visible impact; investigation continues |
| Approved TI API unavailable | TI agent records "no intelligence match" | Investigation continues; no error shown |

Exceptions are never serialised into API responses. Stack traces are logged server-side only. The `detail` field in a 500 response is a fixed string: `"An internal error occurred. Check server logs."`.

---

## 7. Testing Strategy

### Backend

Each detection module has a dedicated test file in `backend/tests/`. All tests are synchronous and use only the fixtures in `conftest.py` — no live network calls.

| Test file | What it covers |
|-----------|---------------|
| `test_health.py` | Existing; 9 tests; must continue to pass |
| `test_email_parser.py` | Parse benign and phishing fixtures; verify field extraction |
| `test_url_extractor.py` | Regex extraction; `parse_url` structural flags |
| `test_header_analyzer.py` | Each header signal fires for synthetic inputs |
| `test_body_analyzer.py` | Keyword and URL-count signals |
| `test_url_analyzer.py` | Each URL structural signal |
| `test_risk_scorer.py` | Score always in [0,100]; all risk_level/verdict/confidence permutations; empty-signal case |
| `test_safe_fetch.py` | RFC 1918 blocked; loopback blocked; non-approved host rejected; approved host + mock response succeeds; redirect to private IP blocked; HTTP scheme rejected |
| `test_mitre_mapper.py` | Valid IDs returned; invalid IDs rejected; empty signals → empty list |
| `test_orchestrator.py` | End-to-end pipeline returns valid `InvestigationResult`; RiskScorer called as service (not agent) |
| `test_api.py` | API-level: 422 on bad input, 200 on valid, 404 on unknown history ID |
| `test_db.py` | Save and retrieve; parameterised queries; `risk_level` and `verdict` stored separately |

SafeFetchProxy is mocked at the class boundary using `unittest.mock.patch` or constructor injection in all tests except `test_safe_fetch.py`, which tests SafeFetchProxy itself with no actual outbound connections (uses `httpx` mock transport).

### Frontend

Vitest + React Testing Library. Key tests:
- `SubmissionForm`: submit with empty input does not call API; size limit enforced.
- `IocList`: no `<a>` elements rendered for any IOC value.
- `RiskScoreGauge`: display clamps to [0, 100].
- `VerdictBadge`: renders correct colour for each of the four verdict values.
- `RiskLevelBadge`: renders correct colour for each of the four risk_level values.
- `sanitizeText`: strips HTML tags from arbitrary strings.
