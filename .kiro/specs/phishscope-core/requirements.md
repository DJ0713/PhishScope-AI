# PhishScope AI — Core Requirements

## Overview

PhishScope AI is an agentic phishing investigation platform. Analysts submit suspicious email content or URLs; the system extracts evidence, runs it through specialised investigation agents, scores risk deterministically, maps supported findings to MITRE ATT&CK, and produces an actionable incident report — all without visiting or executing untrusted content.

---

## 1. Input Submission

### 1.1 Email submission
WHEN a user submits raw email text (pasted headers and body, or .eml format)  
THE SYSTEM SHALL accept the content as a plain text string via the POST /api/v1/analyze endpoint

WHEN a user submits raw email text  
THE SYSTEM SHALL reject the submission with HTTP 422 if the content exceeds 10 MB

WHEN a user submits raw email text  
THE SYSTEM SHALL strip null bytes and non-printable control characters before any parsing begins

WHEN a user submits raw email text  
THE SYSTEM SHALL treat all header values, body text, and any embedded content as untrusted input

### 1.2 URL submission
WHEN a user submits a single URL for investigation  
THE SYSTEM SHALL accept it via the same POST /api/v1/analyze endpoint with a `url` field

WHEN a user submits a URL  
THE SYSTEM SHALL never automatically visit, render, or resolve the submitted URL through any HTTP client, browser, or DNS lookup during the investigation

WHEN a user submits a URL  
THE SYSTEM SHALL reject the submission with HTTP 422 if the URL string exceeds 2 048 characters

### 1.3 Input exclusivity
WHEN a request body contains both `raw_email` and `url` fields  
THE SYSTEM SHALL reject the request with HTTP 422 and a descriptive error message

WHEN a request body contains neither `raw_email` nor `url`  
THE SYSTEM SHALL reject the request with HTTP 422 and a descriptive error message

---

## 2. Evidence Extraction

### 2.1 Email parsing
WHEN a valid email submission is received  
THE SYSTEM SHALL extract: sender address, reply-to address, all recipient addresses, subject, date, message ID, and all header fields

WHEN a valid email submission is received  
THE SYSTEM SHALL extract all URLs present in the email body and headers using pattern matching only (no network calls)

WHEN a valid email submission is received  
THE SYSTEM SHALL extract all domain names, IP addresses, and email addresses found in headers and body

WHEN a valid email submission is received  
THE SYSTEM SHALL record SPF, DKIM, and DMARC header values as extracted fields (presence/absence and raw value; no live DNS lookup for MVP)

### 2.2 URL parsing
WHEN a URL is submitted or extracted from an email  
THE SYSTEM SHALL parse and record: scheme, registrable domain, full path, query parameters, and fragment

WHEN a URL is submitted or extracted from an email  
THE SYSTEM SHALL detect homoglyph characters in the domain using Unicode confusable mapping

WHEN a URL is submitted or extracted from an email  
THE SYSTEM SHALL identify the TLD and flag it if it appears on the high-risk TLD reference list

WHEN a URL is submitted or extracted from an email  
THE SYSTEM SHALL record an IP address literal in the host position as a distinct indicator

---

## 3. Phishing Indicator Detection

### 3.1 Header analysis
WHEN email headers are extracted  
THE SYSTEM SHALL flag a Reply-To address that differs from the From address as a suspicious indicator

WHEN email headers are extracted  
THE SYSTEM SHALL flag a From display name that impersonates a known brand while the domain does not match that brand

WHEN email headers are extracted  
THE SYSTEM SHALL flag absence of SPF, DKIM, or DMARC headers as individual low-weight indicators

WHEN email headers are extracted  
THE SYSTEM SHALL flag a mismatch between the envelope sender and the From header domain

### 3.2 Body analysis
WHEN email body text is extracted  
THE SYSTEM SHALL scan for urgency and pressure language using a configurable keyword list

WHEN email body text is extracted  
THE SYSTEM SHALL flag requests for credentials, payment information, or personal data as high-weight indicators

WHEN email body text is extracted  
THE SYSTEM SHALL count and record the total number of URLs; flag bodies with more than three distinct domains as suspicious

### 3.3 URL structural analysis
WHEN a URL is analysed  
THE SYSTEM SHALL flag use of HTTP (not HTTPS) as a low-weight indicator

WHEN a URL is analysed  
THE SYSTEM SHALL flag a domain with more than four subdomains as a suspicious indicator

WHEN a URL is analysed  
THE SYSTEM SHALL flag detected homoglyph characters as a high-weight indicator

WHEN a URL is analysed  
THE SYSTEM SHALL flag a high-risk TLD as a medium-weight indicator

WHEN a URL is analysed  
THE SYSTEM SHALL flag an IP address literal in the host position as a high-weight indicator

WHEN a URL is analysed  
THE SYSTEM SHALL flag URL-encoded characters in the domain portion as a suspicious indicator

---

## 4. Risk Scoring

### 4.1 Score calculation
WHEN all indicators have been identified  
THE SYSTEM SHALL calculate a deterministic integer risk score in the range [0, 100]

WHEN calculating the risk score  
THE SYSTEM SHALL derive the score exclusively from the weighted sum of identified indicators; no randomness or ML inference for MVP

WHEN calculating the risk score  
THE SYSTEM SHALL include in the response a `signals` list where each entry names the indicator, its weight, and the specific evidence from the input that triggered it

WHEN no indicators are found  
THE SYSTEM SHALL return a risk score of 0 with an empty signals list

### 4.2 Risk level and verdict

The system uses two separate classification fields alongside the numeric score:

- **`risk_level`** reflects the magnitude of the score: `low` (0–24), `medium` (25–49), `high` (50–74), `critical` (75–100).
- **`verdict`** reflects the investigative conclusion: `benign`, `suspicious`, `malicious`, or `inconclusive`.

WHEN a risk score is calculated  
THE SYSTEM SHALL assign a `risk_level` according to: 0–24 → low, 25–49 → medium, 50–74 → high, 75–100 → critical

WHEN a risk score is calculated  
THE SYSTEM SHALL assign a `verdict` according to: score 0–14 with no high-weight signals → benign; score 15–49 or ambiguous signals → suspicious; score ≥ 50 with at least one high-weight signal → malicious; score where confidence is low or signals are insufficient for a clear conclusion → inconclusive

WHEN a risk score is calculated  
THE SYSTEM SHALL include a `confidence` field: high when ≥ 3 signals fire, medium when 1–2 signals fire, low when 0 signals fire

WHEN `confidence` is `low`  
THE SYSTEM SHALL set `verdict` to `inconclusive` regardless of the numeric score

### 4.3 Scoring integrity
WHEN producing a risk score  
THE SYSTEM SHALL NOT infer maliciousness from the absence of intelligence data alone

WHEN producing a risk score  
THE SYSTEM SHALL NOT fabricate indicators or claim an indicator is confirmed malicious without a signal that directly observed it in the submission

---

## 5. Investigation Agents

The investigation pipeline uses four specialised agents. Risk scoring is a deterministic service invoked by the orchestrator directly — it is not an agent.

### 5.1 Evidence Analyst agent
WHEN an investigation is started  
THE SYSTEM SHALL run the Evidence Analyst, which parses the submission and returns a structured list of extracted indicators with plain-English explanations for each

### 5.2 Threat Intelligence agent
WHEN indicators have been extracted  
THE SYSTEM SHALL run the Threat Intelligence agent, which checks extracted indicators against locally available reference data (high-risk TLD list, homoglyph map, known-bad domain wordlist if present)

WHEN the Threat Intelligence agent needs to query an external intelligence service  
THE SYSTEM SHALL route that request through SafeFetchProxy to a pre-approved destination only; it must never query submitted URLs or user-supplied hostnames

WHEN the Threat Intelligence agent finds no match for an indicator  
THE SYSTEM SHALL record "no local intelligence match" and NOT treat the absence as a safe or malicious signal

### 5.3 MITRE Mapper agent
WHEN indicators and intelligence results are available  
THE SYSTEM SHALL run the MITRE Mapper, which maps each supported finding to one or more ATT&CK technique IDs from the local enterprise dataset

WHEN the MITRE Mapper produces a mapping  
THE SYSTEM SHALL include a non-empty `evidence` string identifying which specific indicator triggered the mapping

WHEN the MITRE Mapper cannot find a local ATT&CK technique ID for a candidate mapping  
THE SYSTEM SHALL omit that mapping rather than include an unvalidated ID

### 5.4 Incident Reporter agent
WHEN scoring and mapping are complete  
THE SYSTEM SHALL run the Incident Reporter, which generates a structured report containing: verdict, risk_level, risk score, confidence, executive summary, indicator breakdown, MITRE mappings, IOC list, and recommended actions

### 5.5 Orchestration
WHEN an investigation is requested  
THE SYSTEM SHALL execute the pipeline in this order:
1. Evidence Analyst — extract and structure all indicators
2. Threat Intelligence agent — enrich indicators with local and approved remote intelligence
3. Risk Scorer service — calculate risk_score, risk_level, verdict, and confidence from all collected signals
4. MITRE Mapper agent — map signals to validated ATT&CK techniques
5. Incident Reporter agent — assemble the final InvestigationResult

WHEN any pipeline step raises an unhandled exception  
THE SYSTEM SHALL return HTTP 500 with a sanitised error message; partial results must not be persisted

---

## 6. MITRE ATT&CK Integration

WHEN the application starts  
THE SYSTEM SHALL load the local ATT&CK Enterprise JSON from the path in `MITRE_ATTACK_PATH` and cache it in memory for the lifetime of the process

WHEN the ATT&CK dataset file is absent at startup  
THE SYSTEM SHALL log a warning and continue; MITRE mappings will be empty for all investigations until the file is present

WHEN a technique ID is produced by the mapper  
THE SYSTEM SHALL validate it against the in-memory dataset and reject any ID not found there

---

## 7. Investigation History

### 7.1 Persistence
WHEN an investigation completes successfully  
THE SYSTEM SHALL persist the full result JSON to SQLite using parameterised queries only

WHEN persisting an investigation  
THE SYSTEM SHALL store: UUID, submission timestamp, verdict, risk_level, risk score, confidence, IOC count, subject, and the full result JSON as a text column

WHEN persisting an investigation  
THE SYSTEM SHALL NOT store the raw submitted email body beyond the analysis session

### 7.2 Retrieval
WHEN a GET /api/v1/history request is received  
THE SYSTEM SHALL return a paginated list of past investigations ordered by submission timestamp descending, with default limit 50 and offset 0

WHEN a GET /api/v1/history/{id} request is received with a valid UUID  
THE SYSTEM SHALL return the full stored result for that investigation

WHEN a GET /api/v1/history/{id} request is received with an unknown UUID  
THE SYSTEM SHALL return HTTP 404

---

## 8. API Contract

WHEN any /api/v1/* endpoint receives a malformed JSON body  
THE SYSTEM SHALL return HTTP 422 with a structured error body containing a `detail` field

WHEN any /api/v1/* endpoint encounters an internal error  
THE SYSTEM SHALL return HTTP 500 with a sanitised `detail` message; stack traces must not be exposed in the response body

WHEN the application is running in non-debug mode  
THE SYSTEM SHALL not expose /docs, /redoc, or /openapi.json

---

## 9. Frontend Dashboard

### 9.1 Input interface
WHEN the user opens the dashboard  
THE SYSTEM SHALL present a submission form with two mutually exclusive input modes: paste email and enter URL

WHEN the user selects the email input mode  
THE SYSTEM SHALL provide a multi-line text area and a submit button

WHEN the user selects the URL input mode  
THE SYSTEM SHALL provide a single-line text input and a submit button

WHEN the user submits content  
THE SYSTEM SHALL validate client-side that the input is non-empty and within size limits before sending to the API

### 9.2 Results display
WHEN investigation results are returned  
THE SYSTEM SHALL display: verdict badge, risk_level badge, risk score (numeric and visual), confidence level, executive summary, and recommended actions

WHEN investigation results contain signals  
THE SYSTEM SHALL render each signal with its label, weight contribution, and evidence text

WHEN investigation results contain MITRE mappings  
THE SYSTEM SHALL display each mapping as a technique ID badge with technique name, tactic, and evidence

WHEN investigation results contain IOCs  
THE SYSTEM SHALL display each IOC as plain text or a styled code element; never as a clickable hyperlink

WHEN the email body is displayed anywhere in the UI  
THE SYSTEM SHALL render it as pre-formatted plain text only; never pass it to dangerouslySetInnerHTML

### 9.3 History view
WHEN the user navigates to the history page  
THE SYSTEM SHALL display a list of past investigations with verdict, risk_level, risk score, subject/URL, and timestamp

WHEN the user selects a past investigation  
THE SYSTEM SHALL display the full stored report for that investigation

### 9.4 Report view
WHEN a full report is displayed  
THE SYSTEM SHALL provide a human-readable incident report section distinct from the structured indicator breakdown

---

## 10. Security and Reliability

### 10.1 Submitted URL handling
WHEN the backend receives a submitted URL  
THE SYSTEM SHALL treat it as untrusted data; it must never be passed to any HTTP client, DNS resolver, or subprocess

WHEN the backend receives a submitted URL  
THE SYSTEM SHALL perform only static analysis: structural parsing, pattern matching, and reference-data lookups against the locally loaded TLD list and homoglyph map

### 10.2 SafeFetchProxy — mandatory gateway for all outbound HTTP
WHEN any backend code needs to make an outbound HTTP request (e.g. querying a trusted threat intelligence API)  
THE SYSTEM SHALL route that request exclusively through the `SafeFetchProxy` class; direct use of `httpx`, `requests`, or any other HTTP client outside SafeFetchProxy is prohibited in production code

WHEN SafeFetchProxy resolves the target hostname  
THE SYSTEM SHALL block the request if any resolved IP address falls within any RFC 1918 private range (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16), loopback (127.0.0.0/8, ::1), link-local (169.254.0.0/16, fe80::/10), IPv6 unique-local (fc00::/7), or any other non-routable range; and SHALL connect immediately using the pre-resolved IP address without any subsequent re-resolution, to prevent DNS rebinding attacks

WHEN SafeFetchProxy follows a redirect  
THE SYSTEM SHALL block the redirect if the redirect destination hostname is not on the approved-hosts allowlist, if the destination scheme is not HTTPS, or if the resolved destination IP falls within any non-routable range

WHEN SafeFetchProxy is used  
THE SYSTEM SHALL enforce a maximum of 5 redirects per request

WHEN SafeFetchProxy is used  
THE SYSTEM SHALL enforce a 5-second connection and read timeout

WHEN SafeFetchProxy is used  
THE SYSTEM SHALL enforce a maximum response body size of 5 MB; responses exceeding this limit must be aborted and treated as an error

WHEN SafeFetchProxy is used  
THE SYSTEM SHALL accept only `application/json` and `text/plain` response content types; all other types must be treated as an error

### 10.3 Threat Intelligence — approved destinations only
WHEN the Threat Intelligence agent makes an external intelligence lookup  
THE SYSTEM SHALL send the request only to destinations explicitly listed in the `APPROVED_TI_HOSTS` configuration; any hostname not on the list must be rejected before the request is made

WHEN the Threat Intelligence agent constructs a request to an approved destination  
THE SYSTEM SHALL use only the extracted indicator value as the query parameter; it must never interpolate any other part of the submitted email or URL into the request

WHEN an approved Threat Intelligence API is unavailable or returns an error  
THE SYSTEM SHALL record the failure, treat the indicator as having no intelligence match, and continue the investigation without blocking

### 10.4 General security
WHEN the backend logs any event  
THE SYSTEM SHALL NOT include raw email content, extracted URLs, or API key values in log output at any level

WHEN the application configuration is loaded  
THE SYSTEM SHALL read all secrets and API keys from environment variables only; none may be hardcoded in source files

---

## 11. Testing

WHEN the backend test suite is run  
THE SYSTEM SHALL execute tests for each detection module in isolation, using only fixed fixture inputs

WHEN the backend test suite is run  
THE SYSTEM SHALL verify the risk scorer always returns a score in [0, 100] for any valid input

WHEN the backend test suite is run  
THE SYSTEM SHALL verify the MITRE mapper never returns a technique ID absent from the local dataset

WHEN the backend test suite is run  
THE SYSTEM SHALL mock SafeFetchProxy at its class boundary in all tests; no live network calls are permitted in the test suite

WHEN the backend test suite is run  
THE SYSTEM SHALL include at least one test verifying that SafeFetchProxy blocks a request to an RFC 1918 address

WHEN the existing test suite (test_health.py) is run after any change  
THE SYSTEM SHALL continue to pass all 9 existing tests without modification
