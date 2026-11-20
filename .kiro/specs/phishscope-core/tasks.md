# PhishScope AI — Implementation Tasks

Each task is independently testable. Tasks within a phase may be worked in parallel unless a dependency is noted. Phases must be completed in order.

---

## Phase 1 — Data Models and Schemas

- [x] 1. Define backend Pydantic schemas in `app/schemas.py`
  - [ ] 1.1 Create `app/schemas.py` with `AnalysisRequest`, `Signal`, `MitreMapping`, `Ioc`, `InvestigationResult`, and `HistoryEntry` Pydantic v2 models
  - [ ] 1.2 Add model-level validators to `AnalysisRequest`: exactly one of `raw_email`/`url` must be non-None; `raw_email` ≤ 10 MB; `url` ≤ 2048 chars; use `model_config = ConfigDict(str_strip_whitespace=True, frozen=True)`
  - [ ] 1.3 Add field-level validator to `Signal` and `MitreMapping` ensuring `evidence` is non-empty
  - [ ] 1.4 Add field-level validator to `InvestigationResult` ensuring `risk_score` is in [0, 100]
  - [ ] 1.5 Define `verdict` as `Literal["benign","suspicious","malicious","inconclusive"]` and `risk_level` as `Literal["low","medium","high","critical"]` as separate fields on `InvestigationResult` and `HistoryEntry`

- [x] 2. Define shared detection dataclasses in `detection/models.py`
  - [ ] 2.1 Create `detection/models.py` with frozen dataclasses: `ExtractedEmail`, `ParsedUrl`, `IndicatorSignal`, `Ioc`, and `ScoreResult`
  - [ ] 2.2 Add `Ioc` with fields: `type: str` (one of `"url"`, `"domain"`, `"email_address"`, `"ip_address"`, `"hash"`) and `value: str`; this dataclass is used internally by agents and detection modules; `app/schemas.py` defines a separate Pydantic `Ioc` model for API serialisation
  - [ ] 2.3 Add `ScoreResult` with fields: `risk_score: int`, `risk_level: Literal[...]`, `verdict: Literal[...]`, `confidence: Literal[...]`
  - [ ] 2.4 Add all other fields specified in the design document; use `list` and `str | None` types with Python 3.12 syntax

- [x] 3. Update `frontend/src/types/index.ts` to match backend schemas
  - [ ] 3.1 Add `Verdict` type as `'benign' | 'suspicious' | 'malicious' | 'inconclusive'`
  - [ ] 3.2 Add `RiskLevel` type as `'low' | 'medium' | 'high' | 'critical'`
  - [ ] 3.3 Rename `AnalysisResult` interface to `InvestigationResult`; add both `verdict: Verdict` and `risk_level: RiskLevel` fields; remove the old single-field verdict
  - [ ] 3.4 Update `HistoryEntry` to include both `verdict: Verdict` and `risk_level: RiskLevel` fields
  - [ ] 3.5 Update `frontend/src/services/api.ts` to use `InvestigationResult` wherever `AnalysisResult` was used

---

## Phase 2 — Detection Modules

- [x] 4. Implement `detection/url_extractor.py`
  - [ ] 4.1 Implement `extract_urls(text: str) -> list[str]` using regex; return deduplicated list; no network calls
  - [ ] 4.2 Implement `parse_url(url, tld_list, homoglyph_map) -> ParsedUrl` using `urllib.parse`; detect IP literals, homoglyphs, high-risk TLDs, subdomain depth, and encoded domain chars
  - [ ] 4.3 Write `tests/test_url_extractor.py` covering: extraction from body text, extraction from headers, `parse_url` flags for each structural indicator, clean URL returns no flags

- [x] 5. Implement `detection/email_parser.py`
  - [ ] 5.1 Implement `parse_email(raw: str) -> ExtractedEmail` using Python stdlib `email` module
  - [ ] 5.2 Add sanitisation step: strip null bytes and non-printable control characters (codepoints < 32 except tab/CR/LF) before parsing
  - [ ] 5.3 Extract all header fields, body text (plain-text part preferred; fall back to stripping HTML), URLs (via `url_extractor`), domains, IPs, and email addresses
  - [ ] 5.4 Write `tests/test_email_parser.py` using `sample_benign.eml` and `sample_phishing.eml` fixtures; verify all fields populated correctly

- [x] 6. Implement `detection/header_analyzer.py`
  - [ ] 6.1 Implement `analyze_headers(email: ExtractedEmail) -> list[IndicatorSignal]`
  - [ ] 6.2 Add signal for Reply-To mismatch (weight 20)
  - [ ] 6.3 Add signal for From display name vs domain brand impersonation (weight 25)
  - [ ] 6.4 Add signals for absent SPF, DKIM, DMARC headers (weight 5 each)
  - [ ] 6.5 Add signal for envelope-from / From domain mismatch (weight 15)
  - [ ] 6.6 Write `tests/test_header_analyzer.py`; test each signal fires on appropriate synthetic input and does not fire on clean input

- [x] 7. Implement `detection/body_analyzer.py`
  - [ ] 7.1 Implement `analyze_body(email: ExtractedEmail) -> list[IndicatorSignal]`; load keyword list from `datasets/phishing_keywords.txt` as a module-level constant
  - [ ] 7.2 Add signal for urgency keywords matched in body (weight 10 per unique keyword matched, capped at 30)
  - [ ] 7.3 Add signal for credential/payment request keywords (weight 20)
  - [ ] 7.4 Add signal for more than 3 distinct domains in body URLs (weight 15)
  - [ ] 7.5 Write `tests/test_body_analyzer.py`; verify each signal with inline fixture text; verify no false positive on plain business email text

- [x] 8. Implement `detection/url_analyzer.py`
  - [ ] 8.1 Implement `analyze_url(parsed: ParsedUrl) -> list[IndicatorSignal]`
  - [ ] 8.2 Add signal for HTTP scheme (weight 5)
  - [ ] 8.3 Add signal for more than 4 subdomains (weight 10)
  - [ ] 8.4 Add signal for homoglyph in domain (weight 30)
  - [ ] 8.5 Add signal for high-risk TLD (weight 20)
  - [ ] 8.6 Add signal for IP literal in host (weight 25)
  - [ ] 8.7 Add signal for URL-encoded characters in domain (weight 15)
  - [ ] 8.8 Write `tests/test_url_analyzer.py`; test each signal independently with a minimal `ParsedUrl` fixture

- [x] 9. Implement `detection/risk_scorer.py`
  - [ ] 9.1 Implement `score(signals: list[IndicatorSignal]) -> ScoreResult` as a plain module-level function (not a class): `risk_score` = clamped weighted sum; `confidence` from signal count (0 → low, 1–2 → medium, ≥ 3 → high); `risk_level` from score thresholds (0–24 low, 25–49 medium, 50–74 high, 75–100 critical); `verdict` from score + signal weight composition (see design §2.2 for rules)
  - [ ] 9.2 Write `tests/test_risk_scorer.py`: assert `risk_score` always in [0, 100]; assert each `risk_level` threshold boundary; assert all three `confidence` levels; assert all four `verdict` values with appropriate signal sets; assert empty input returns `ScoreResult(0, "low", "inconclusive", "low")`

---

## Phase 3 — Reference Data

- [ ] 10. Create bundled reference data files
  - [ ] 10.1 Create `datasets/suspicious_tlds.txt` with a curated list of high-risk TLDs (one per line, no leading dot; include at minimum: xyz, tk, ml, ga, cf, gq, top, click, link, work, loan, men, win, download, stream)
  - [ ] 10.2 Create `datasets/homoglyph_map.json` with a JSON object mapping visually similar Unicode characters to their ASCII equivalents (cover Cyrillic, Greek, and common Latin lookalikes used in phishing domains)
  - [ ] 10.3 Create `datasets/phishing_keywords.txt` with urgency and credential-request terms (one per line; include at minimum: urgent, immediately, suspended, verify, confirm, update, unusual activity, limited time, click here, login, password, account, security alert, action required)

---

## Phase 4 — SafeFetchProxy

- [ ] 11. Implement `detection/safe_fetch.py`
  - [ ] 11.1 Implement `SafeFetchProxy.__init__(approved_hosts, timeout_seconds, max_redirects, max_response_bytes)` storing all configuration
  - [ ] 11.2 Implement host allowlist check: reject any target hostname not in `approved_hosts` before any connection attempt; raise `SafeFetchError`
  - [ ] 11.3 Implement DNS pre-resolution and IP blocking: resolve the hostname using `socket.getaddrinfo`; check every returned address against RFC 1918 (10/8, 172.16/12, 192.168/16), loopback (127/8, ::1), link-local (169.254/16, fe80::/10), and other non-routable ranges; raise `SafeFetchError` if any blocked range matches
  - [ ] 11.4 Implement scheme enforcement: reject any URL whose scheme is not `https`; raise `SafeFetchError`
  - [ ] 11.5 Implement redirect handling: re-validate scheme and destination IP on every redirect; reject HTTPS → HTTP downgrades; raise `SafeFetchError` after 5 redirects
  - [ ] 11.6 Implement response-size limit: abort and raise `SafeFetchError` if response body exceeds `max_response_bytes`
  - [ ] 11.7 Implement Content-Type filtering: raise `SafeFetchError` if response Content-Type is not `application/json` or `text/plain`
  - [ ] 11.8 Return `SafeFetchResponse(status_code, content_type, body)` on success
  - [ ] 11.9 Write `tests/test_safe_fetch.py` using `httpx` mock transport (no real network): RFC 1918 target raises `SafeFetchError`; loopback IPv4 target raises `SafeFetchError`; loopback IPv6 (::1) raises `SafeFetchError`; IPv6 unique-local (fc00::/7) raises `SafeFetchError`; non-approved host raises `SafeFetchError`; HTTP URL raises `SafeFetchError`; redirect to private IP raises `SafeFetchError`; redirect to non-approved hostname raises `SafeFetchError`; HTTPS → HTTP redirect raises `SafeFetchError`; oversized response raises `SafeFetchError`; non-JSON/text Content-Type raises `SafeFetchError`; valid approved-host HTTPS request returns `SafeFetchResponse` with correct fields

---

## Phase 5 — Investigation Agents

- [ ] 12. Create agent infrastructure
  - [ ] 12.1 Create `agents/context.py` with the `InvestigationContext` dataclass; import all types (`ExtractedEmail`, `ParsedUrl`, `IndicatorSignal`, `Ioc`, `ScoreResult`) from `detection/models` — not from `app/schemas`; include fields: `raw_urls: list[str]` (populated by EvidenceAnalyst), `parsed_urls: list[ParsedUrl]` (populated by ThreatIntelAgent), and `score_result: ScoreResult | None`
  - [ ] 12.2 Create `agents/base.py` with the `BaseAgent` abstract class defining the `run(context) -> context` interface

- [ ] 13. Implement `agents/evidence_analyst.py`
  - [ ] 13.1 Implement `EvidenceAnalyst.run(ctx)`: if `ctx.request.raw_email`, call `email_parser.parse_email()` to populate `ctx.extracted_email`; call `url_extractor.extract_urls(body_text)` to populate `ctx.raw_urls` with raw URL strings; if `ctx.request.url`, store the submitted URL as a single entry in `ctx.raw_urls`; populate `ctx.iocs` from extracted email addresses, domains, IPs, and raw URL strings using the `Ioc` dataclass from `detection/models.py`
  - [ ] 13.2 `EvidenceAnalyst` must not call `url_extractor.parse_url()` — it has no access to `tld_list` or `homoglyph_map`; it calls only `url_extractor.extract_urls()` for raw string extraction

- [ ] 14. Implement `agents/threat_intel.py`
  - [ ] 14.1 Implement `ThreatIntelAgent.__init__(tld_list, homoglyph_map, safe_fetch_proxy: SafeFetchProxy | None)` storing injected dependencies; `safe_fetch_proxy` is `None` when external lookups are disabled
  - [ ] 14.2 Implement `ThreatIntelAgent.run(ctx)`: call `url_extractor.parse_url(raw_url, tld_list, homoglyph_map)` for each raw URL string in `ctx.raw_urls` to produce `ParsedUrl` objects; populate `ctx.parsed_urls` with the results; append structural `IndicatorSignal` entries to `ctx.signals` based on `ParsedUrl` flags
  - [ ] 14.3 When `safe_fetch_proxy` is not `None` and `APPROVED_TI_HOSTS` is configured: construct the lookup URL from a hardcoded approved base URL with only the extracted indicator value as a query parameter; call `safe_fetch_proxy.get(url)`; never use submitted email/URL content to construct the target hostname
  - [ ] 14.4 When `SafeFetchError` is raised or the TI API returns an error response: log the failure at WARNING level; record "external intelligence lookup failed" in the signal evidence; continue the investigation
  - [ ] 14.5 Write no tests that make real network calls; mock `SafeFetchProxy.get` via constructor injection in threat intel tests

- [ ] 15. Implement `agents/mitre_mapper.py`
  - [ ] 15.1 Implement `MitreMapperAgent.run(ctx)`: call `mitre.mapper.map_signals(ctx.signals, attack_index)`; write validated mappings to `ctx.mitre_mappings`; log a warning (not an error) for any signal with no mapping

- [ ] 16. Implement `agents/incident_reporter.py`
  - [ ] 16.1 Implement `IncidentReporter.run(ctx)`: construct `InvestigationResult` with a UUID4 `id`, ISO-8601 `analyzed_at`, all context fields including both `verdict` and `risk_level` from `ctx.score_result`, generated `summary`, and `recommended_actions`
  - [ ] 16.2 Generate `summary`: 2–3 sentences describing verdict, risk_level, the top 3 signals by weight, and the submission type (email vs URL)
  - [ ] 16.3 Generate `recommended_actions` keyed to `verdict`: benign → ["No action required; monitor for recurrence"]; suspicious → ["Review sender reputation", "Do not click links", "Verify with sender through a separate channel"]; malicious → ["Quarantine email", "Block sender domain", "Report to security team"]; inconclusive → ["Treat with caution", "Request additional evidence", "Escalate if in doubt"]

- [ ] 17. Implement `agents/orchestrator.py`
  - [ ] 17.1 Implement `Orchestrator.__init__(attack_data, tld_list, homoglyph_map, safe_fetch_proxy: SafeFetchProxy | None)` storing injected dependencies
  - [ ] 17.2 Implement `Orchestrator.run(request) -> InvestigationResult` running steps in the order defined in design §2.3: (1) EvidenceAnalyst; (2) ThreatIntelAgent (calls `parse_url`, appends structural signals); (3) orchestrator directly calls `header_analyzer.analyze_headers()`, `body_analyzer.analyze_body()`, and `url_analyzer.analyze_url()` per parsed URL, merges all signals, then calls `risk_scorer.score()` as a module function; (4) MitreMapperAgent; (5) IncidentReporter; wrap the full pipeline in a try/except; re-raise as a custom `OrchestrationError` on failure
  - [ ] 17.3 Write `tests/test_orchestrator.py`: end-to-end with phishing fixture returns `InvestigationResult` with `risk_score > 0`; result contains both `verdict` and `risk_level` fields with valid values; benign fixture returns `risk_score` ≥ 0; bad input raises `OrchestrationError`; confirm `risk_scorer.score` is called as a plain module function (not via any agent's `run()` method); SafeFetchProxy mocked via constructor injection

---

## Phase 6 — MITRE ATT&CK Integration

- [ ] 18. Implement `mitre/loader.py`
  - [ ] 18.1 Implement `load_attack_data(path: Path) -> dict` parsing the ATT&CK Enterprise JSON STIX bundle
  - [ ] 18.2 Build and return an index `{technique_id: {name, tactic, description}}` covering only `attack-pattern` objects with external reference source `mitre-attack`
  - [ ] 18.3 Handle `FileNotFoundError` gracefully: return an empty dict; callers check for empty dict and produce no mappings

- [ ] 19. Implement `mitre/mapper.py`
  - [ ] 19.1 Define `SIGNAL_TO_TECHNIQUES` static mapping (see design document for initial entries)
  - [ ] 19.2 Implement `map_signals(signals, attack_index) -> list[MitreMapping]`; look up each signal ID; validate each candidate technique ID against `attack_index`; skip invalid IDs silently; include validated mappings only
  - [ ] 19.3 Write `tests/test_mitre_mapper.py`: valid signal with mocked index returns correct mapping; unknown technique ID in static map is skipped; signal with no entry in static map returns no mapping; empty signals list returns empty list

---

## Phase 7 — Database Layer

- [ ] 20. Implement `app/db.py`
  - [ ] 20.1 Implement `init_db(db_path: Path)` creating the `investigations` table with columns: `id`, `analyzed_at`, `verdict`, `risk_level`, `risk_score`, `confidence`, `ioc_count`, `subject`, `result_json`
  - [ ] 20.2 Implement `save_investigation(result: InvestigationResult, subject: str, db_path: Path)` using parameterised `INSERT`; store both `verdict` and `risk_level` as separate columns; store full result as JSON string in `result_json`
  - [ ] 20.3 Implement `get_history(limit: int, offset: int, db_path: Path) -> list[HistoryEntry]` with `ORDER BY analyzed_at DESC`; return both `verdict` and `risk_level` in each row
  - [ ] 20.4 Implement `get_investigation_by_id(id: str, db_path: Path) -> InvestigationResult | None`; return `None` if not found
  - [ ] 20.5 Write `tests/test_db.py` using a temporary in-memory SQLite database (`":memory:"`); test save/retrieve round-trip preserves both `verdict` and `risk_level`; test missing ID returns `None`; verify all queries use `?` placeholders

---

## Phase 8 — API Routes

- [ ] 21. Wire up `app/main.py` lifespan and dependency injection
  - [ ] 21.1 In the `lifespan` function, call `init_db()`, load ATT&CK data via `mitre/loader.py`, load TLD list and homoglyph map from `datasets/`, instantiate `SafeFetchProxy` with `approved_hosts` from `settings.approved_ti_hosts` if the set is non-empty (pass `None` to `Orchestrator` if empty), and instantiate `Orchestrator`; store all as app state
  - [ ] 21.2 Add `approved_ti_hosts` (frozenset parsed from `APPROVED_TI_HOSTS` env var, default empty) to `app/config.py`
  - [ ] 21.3 Create a FastAPI dependency `get_orchestrator()` that returns the `Orchestrator` instance from app state

- [ ] 22. Implement `app/routes/analyze.py`
  - [ ] 22.1 Define `POST /api/v1/analyze` accepting `AnalysisRequest`, calling `orchestrator.run()`, persisting to DB, and returning `InvestigationResult`
  - [ ] 22.2 Catch `OrchestrationError` and return HTTP 500 with the fixed sanitised detail string
  - [ ] 22.3 Register the router in `app/main.py` under `settings.api_prefix`

- [ ] 23. Implement `app/routes/history.py`
  - [ ] 23.1 Define `GET /api/v1/history` with `limit` and `offset` query params; return `list[HistoryEntry]`
  - [ ] 23.2 Define `GET /api/v1/history/{id}`; call `get_investigation_by_id()`; return `InvestigationResult` or HTTP 404
  - [ ] 23.3 Register the router in `app/main.py`

- [ ] 24. Write API integration tests in `tests/test_api.py`
  - [ ] 24.1 `POST /api/v1/analyze` with valid phishing email fixture returns 200 and an `InvestigationResult` JSON containing both `verdict` and `risk_level` fields
  - [ ] 24.2 `POST /api/v1/analyze` with both fields returns 422
  - [ ] 24.3 `POST /api/v1/analyze` with neither field returns 422
  - [ ] 24.4 `POST /api/v1/analyze` with oversized input returns 422
  - [ ] 24.5 `GET /api/v1/history` returns 200 and a list (may be empty)
  - [ ] 24.6 `GET /api/v1/history/{unknown_id}` returns 404

---

## Phase 9 — Frontend Implementation

- [ ] 25. Create frontend application shell
  - [ ] 25.1 Create `frontend/src/components/Layout.tsx` with navigation bar (links to Investigate and History pages) and page wrapper using Tailwind CSS
  - [ ] 25.2 Create `frontend/src/pages/InvestigatePage.tsx`, `frontend/src/pages/HistoryPage.tsx`, and `frontend/src/pages/ReportPage.tsx` as stub components
  - [ ] 25.3 Wire up React Router v7 routes in `App.tsx`: `/` → `InvestigatePage`, `/history` → `HistoryPage`, `/history/:id` → `ReportPage`

- [ ] 26. Implement the submission form
  - [ ] 26.1 Create `frontend/src/features/investigate/SubmissionForm.tsx` with toggle between email and URL input modes
  - [ ] 26.2 Implement client-side validation: non-empty check; email mode size limit (10 MB); URL mode max length (2048 chars); show inline error messages
  - [ ] 26.3 Call `analyzeSubmission()` from `services/api.ts` on submit; show loading state during the request

- [ ] 27. Implement the investigation report components
  - [ ] 27.1 Create `frontend/src/components/VerdictBadge.tsx` rendering a colour-coded badge for each of the four verdict values: benign (green), suspicious (yellow), malicious (red), inconclusive (grey)
  - [ ] 27.2 Create `frontend/src/components/RiskLevelBadge.tsx` rendering a colour-coded badge for each of the four risk_level values: low (green), medium (yellow), high (orange), critical (red)
  - [ ] 27.3 Create `frontend/src/components/RiskScoreGauge.tsx` using Recharts RadialBarChart; clamp displayed value to [0, 100]
  - [ ] 27.4 Create `frontend/src/components/SignalList.tsx` and `SignalRow.tsx`; display label, weight, and evidence text; no links
  - [ ] 27.5 Create `frontend/src/components/MitrePanel.tsx` and `TechniqueChip.tsx`; display technique ID, name, tactic, and evidence; no links
  - [ ] 27.6 Create `frontend/src/components/IocList.tsx` and `IocRow.tsx`; render each value inside `<code>`, never `<a href>`
  - [ ] 27.7 Create `frontend/src/features/investigate/InvestigationReport.tsx` composing all report sub-components; show both `VerdictBadge` and `RiskLevelBadge`
  - [ ] 27.8 Add a `sanitizeText(s: string) -> string` utility to `frontend/src/utils/sanitize.ts` that strips HTML tags; use it before rendering any string from the API

- [ ] 28. Implement the history and report pages
  - [ ] 28.1 Create `frontend/src/features/history/HistoryTable.tsx` fetching from `getHistory()` and rendering a table of past investigations with both verdict and risk_level columns
  - [ ] 28.2 Create `frontend/src/features/history/HistoryRow.tsx` displaying `VerdictBadge`, `RiskLevelBadge`, score, subject, and timestamp; link row to `/history/:id`
  - [ ] 28.3 Implement `ReportPage.tsx`: call `getAnalysisById(id)` from the route param; render `InvestigationReport` with the result; show 404 message on HTTP 404

---

## Phase 10 — Frontend Tests

- [ ] 29. Add Vitest and React Testing Library
  - [ ] 29.1 Install `vitest`, `@vitest/coverage-v8`, `@testing-library/react`, `@testing-library/jest-dom`, and `jsdom` as dev dependencies in `frontend/`
  - [ ] 29.2 Add `test` script to `frontend/package.json`: `"test": "vitest run"`
  - [ ] 29.3 Configure Vitest in `vite.config.ts`: add `test: { environment: 'jsdom', setupFiles: ['./src/test/setup.ts'] }`
  - [ ] 29.4 Create `frontend/src/test/setup.ts` importing `@testing-library/jest-dom`

- [ ] 30. Write frontend tests
  - [ ] 30.1 Write `SubmissionForm.test.tsx`: submit with empty input does not invoke the API; size limit error shown for oversized email
  - [ ] 30.2 Write `IocList.test.tsx`: render a list of IOCs; assert no `<a>` elements are present in the output
  - [ ] 30.3 Write `RiskScoreGauge.test.tsx`: score of 0 and 100 render without error; value above 100 is clamped to 100; value below 0 is clamped to 0
  - [ ] 30.4 Write `VerdictBadge.test.tsx`: each of the four verdict values renders a visually distinct badge; no anchors rendered
  - [ ] 30.5 Write `RiskLevelBadge.test.tsx`: each of the four risk_level values renders a visually distinct badge
  - [ ] 30.6 Write `sanitize.test.ts`: plain text passes through unchanged; `<script>` tags are stripped; HTML attributes are stripped

---

## Phase 11 — Integration and Polish

- [ ] 31. End-to-end integration verification
  - [ ] 31.1 Run the full backend test suite (`pytest tests/ -v`); confirm all tests pass including the original 9 health tests
  - [ ] 31.2 Run `ruff check` and `ruff format --check` over all backend source; fix any issues
  - [ ] 31.3 Run `npm run lint` and `npx tsc --noEmit` in `frontend/`; fix any issues
  - [ ] 31.4 Run `npm run test` in `frontend/`; confirm all frontend tests pass
  - [ ] 31.5 Start the backend (`uvicorn app.main:app --reload`) and frontend (`npm run dev`) together; manually submit the phishing fixture email via the UI and verify the full report renders verdict, risk_level, risk_score, signals, MITRE mappings, and IOCs correctly

- [ ] 32. Documentation and configuration finalisation
  - [ ] 32.1 Update `README.md` with any setup steps added during implementation (e.g. reference data files, Vitest, `APPROVED_TI_HOSTS`)
  - [ ] 32.2 Verify `.env.example` reflects all variables including `APPROVED_TI_HOSTS` (default empty)
  - [ ] 32.3 Verify `.gitignore` covers all generated and secret files
  - [ ] 32.4 Confirm the ATT&CK dataset download instructions in `datasets/README.md` remain accurate
