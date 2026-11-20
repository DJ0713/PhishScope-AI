# datasets/

This directory holds reference data files consumed by the backend at startup.
None of these files are auto-downloaded; see instructions below.

## MITRE ATT\&CK Enterprise — `mitre_attack_enterprise.json`

The backend MITRE mapper loads this file at startup from the path configured
in `MITRE_ATTACK_PATH` (default: `datasets/mitre_attack_enterprise.json`).

**Download:**

1. Visit the MITRE ATT&CK STIX data repository:
   <https://github.com/mitre-attack/attack-stix-data>
2. Download the latest `enterprise-attack.json` from the `enterprise-attack/`
   directory (e.g. `enterprise-attack-16.1.json`).
3. Rename it to `mitre_attack_enterprise.json` and place it in this directory.

Alternatively, use the ATT&CK workbench API or TAXII feed — but the backend
will only read a **local file**. It never makes live network calls to ATT&CK
services at analysis time.

> **Important:** The mapper validates every technique ID it emits against this
> dataset. Any ID absent from the file is rejected as a schema error.

## Other reference data (future)

| File | Purpose |
|------|---------|
| `phishing_keywords.txt` | Urgency and impersonation keywords for body analysis |
| `suspicious_tlds.txt` | High-risk TLD list for URL scoring |
| `homoglyph_map.json` | Unicode confusable character mappings |

These files will be added when the corresponding detection modules are
implemented.
