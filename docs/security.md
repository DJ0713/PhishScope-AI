# PhishScope AI — Security Architecture & Threat Model

This document outlines the security controls, design principles, boundaries, and known limitations of PhishScope AI.

---

## 1. Input Validation & Trust Boundaries

All inputs arriving at `POST /api/v1/analyze` (whether a raw `.eml` string or a submitted URL) are treated as **untrusted, adversarial input** from the instant they reach the application boundary.

- **Payload Envelopes**:
  - `raw_email`: Maximum 10 MB (`10,485,760` bytes). Requests exceeding this limit are rejected with HTTP 422 before memory allocation.
  - `url`: Maximum 2,048 characters.
  - Strict exclusivity: Exactly one of `raw_email` or `url` must be provided.
- **Parsing Sanitization**:
  - The email parser strips null bytes (`\x00`) and non-printable ASCII control characters (codepoints < 32 except tab, newline, carriage return) prior to parsing RFC 5322 MIME structures.
- **Client Sanitization**:
  - The frontend runs all server-returned strings through `sanitizeText()` (`src/utils/sanitize.ts`), stripping `<script>`, HTML tags, and attribute injections before rendering.

---

## 2. Safe Fetch & SSRF Protections

PhishScope AI is deliberately designed **never** to execute open web crawls or arbitrarily fetch submitted links.

### No Browser-Side URL Navigation
- The frontend dashboard **never** navigates to, scrapes, or links to extracted URLs.
- All extracted IOCs (URLs, domains, IPs) are rendered exclusively inside `<code>` tags. No clickable `<a href>` tags are generated for untrusted IOC values.

### Backend SafeFetchProxy
When the threat intelligence agent evaluates an external target:
1. **Pre-flight Host Allowlisting**:
   - Outbound connections are restricted to hosts explicitly configured in `APPROVED_TI_HOSTS` (plus `safebrowsing.googleapis.com`, `urlhaus-api.abuse.ch`, and `checkurl.phishtank.com` only when their respective providers are configured).
   - OpenPhish operates strictly on a local feed file (`OPENPHISH_FEED_PATH`) and performs no outbound network requests.
   - Submitted suspicious URLs are **never** visited, opened, or resolved; only exact URL strings are sent as query/form parameters to approved TI endpoints.
   - `SafeFetchProxy.post()` enforces a 1 MB request-body cap and rejects all redirects.
2. **API Key Protection & Sanitization**:
   - Provider credentials (`GOOGLE_SAFE_BROWSING_API_KEY`, `URLHAUS_AUTH_KEY`, `PHISHTANK_API_KEY`) are stored exclusively on the backend and never exposed to the frontend, `/health`, or `InvestigationResult` payloads.
   - All exception messages and logs pass through `sanitize_secret()` / `_sanitize_key()`, redacting both raw and URL-encoded forms of any secret with `[REDACTED]`.
   - Provider failures emit `external_ti_lookup_failed` (`weight=0`) so errors never silently become clean verdicts. Reputation matches alone do not establish MITRE ATT&CK techniques.
2. **DNS Pinning**:
   - The domain is resolved before connection; the exact resolved IP address is pinned to avoid DNS rebinding (TOCTOU) attacks.
3. **SSRF Blocking**:
   - The resolved address is checked against `ipaddress.is_private`, `is_loopback`, `is_reserved`, `is_multicast`, and link-local ranges (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `::1`, `fe80::/10`).
   - Private, internal, or loopback IPs are immediately rejected with `BlockedAddressError`.
4. **IPv6 Scope Index Stripping**:
   - Removes `%interface` scope delimiters (e.g. `fe80::1%eth0`) before address validation to prevent parsing bypasses.
5. **Redirect Limits**:
   - Redirect chains are capped at 5 redirects, with every intermediate hop re-validated against the IP blocklist and host allowlist.

---

## 3. Evidence-Based MITRE ATT&CK Mapping

- **Local STIX Bundle**: Mappings are validated strictly against a local MITRE ATT&CK STIX 2.1 dataset file (`datasets/mitre_attack_enterprise.json`).
- **No Hallucinated Techniques**: A technique (e.g. `T1566.002 - Phishing: Spearphishing Link`) is mapped **only** when concrete technical indicators are present in the investigation context.
- **Advisory Nature**: MITRE ATT&CK mappings provide heuristic, evidence-backed suggestions to guide human analyst triage; they are not forensic proof of specific adversary attribution.

---

## 4. Privacy & Data Minimization

- **Zero Raw Email Retention**: The full body text and headers of submitted emails are never saved to the SQLite database.
- **Stored Data**: Only investigation metadata is retained:
  - Timestamp, investigation UUID, verdict, risk score, confidence rating, signal list, IOC list, and subject/target identifier.
- **No Logging of Sensitive Payloads**: Application logs record processing steps and errors without dumping raw email bodies or confidential payload contents.

---

## 5. API Error Sanitization

- Internal errors (such as `OrchestrationError` or unexpected unhandled exceptions) log the detailed stack trace to the server logs.
- The HTTP response returned to the client is sanitized:
  ```json
  {
    "detail": "An internal error occurred during analysis. Check server logs."
  }
  ```
  This prevents database schemas, file paths, or internal tracebacks from leaking to external clients.

---

## 6. Known Security Limitations & Boundaries

1. **Static Analysis Limitations**: Heuristic analysis evaluates structural, header, and linguistic patterns. High-novelty attacks without known indicators or using trusted cloud infrastructure (e.g. Microsoft/Google forms) may score as suspicious or inconclusive rather than malicious.
2. **Offline Threat Intel**: By default, no external API keys (`VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`) are required or active. Live reputation lookups require operator configuration and approved network boundaries.
3. **Encrypted Attachments**: Password-protected archives or encrypted attachments are not decrypted automatically.
