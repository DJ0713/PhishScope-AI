# PhishScope AI — Product

## Vision

PhishScope AI is an agentic phishing investigation and threat intelligence platform. It accepts raw email samples and suspicious URLs, runs automated multi-stage analysis, and returns structured, evidence-backed threat reports that map observed indicators to the MITRE ATT&CK framework. The goal is to reduce the time and expertise required to triage a phishing sample from minutes-to-hours down to seconds.

## Target Users

- Security analysts and SOC teams triaging incoming phishing reports.
- Incident responders who need a quick first-pass verdict before deeper investigation.
- Threat intelligence researchers building corpora of phishing indicators.
- Hackathon evaluators assessing agentic AI applied to cybersecurity.

## Core Features

### MVP (in-scope)

| # | Feature | Description |
|---|---------|-------------|
| 1 | Email ingestion | Accept raw `.eml` or pasted email text; parse headers, body, and attachments metadata. |
| 2 | URL extraction | Extract all URLs from email body and headers without visiting them. |
| 3 | Static indicator analysis | Analyse email headers (SPF/DKIM/DMARC alignment, Reply-To mismatch, sender spoofing), URL structure (domain age signals, homoglyph detection, suspicious TLDs, redirect chains via allowlisted safe-fetch proxy), and body content (urgency language, impersonation keywords). |
| 4 | Evidence-based risk scoring | Produce a numeric risk score (0–100) derived from weighted, observable signals. Each contributing signal must be listed in the report. |
| 5 | MITRE ATT&CK mapping | Map confirmed indicators to ATT&CK techniques (e.g., T1566.001 Spearphishing Attachment, T1598 Phishing for Information). Mappings must cite the specific evidence that triggered them; no speculative mappings. |
| 6 | Threat report generation | Return a structured JSON report and a human-readable summary with verdict (Benign / Suspicious / Malicious), confidence level, indicators of compromise (IOCs), and recommended actions. |
| 7 | Investigation dashboard | React frontend showing submitted samples, verdicts, score breakdowns, and ATT&CK technique badges. |
| 8 | Sample history | Persist past analyses in SQLite so analysts can review and compare previous cases. |

### Stretch Goals (out of MVP scope)

- Real-time threat feed integration (VirusTotal, AbuseIPDB, URLhaus).
- Multi-email campaign clustering using ML similarity.
- Export to STIX 2.1 format.
- User authentication and multi-tenant workspace.
- Webhook notifications.

## Non-Goals

- Automatic remediation (blocking senders, quarantining email) — the platform is read-only intelligence.
- Visiting or rendering suspicious URLs in an uncontrolled environment.
- Fabricating or inferring threat intelligence without observable evidence.
- Storing or transmitting email content outside the local deployment.
- Replacing a full EDR or SIEM platform.
