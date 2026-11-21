# datasets/

This directory holds reference data files consumed by the backend at startup.
None of these files are auto-downloaded over the network during analysis or startup; see instructions below.

## MITRE ATT&CK Enterprise — `mitre_attack_enterprise.json`

The backend MITRE mapper loads this file at startup from the path configured
in `MITRE_ATTACK_PATH` (default: `datasets/mitre_attack_enterprise.json`).

**Download Instructions:**

1. Visit the MITRE ATT&CK STIX data repository:
   <https://github.com/mitre-attack/attack-stix-data>
2. Download the latest `enterprise-attack.json` from the `enterprise-attack/`
   directory (e.g. `enterprise-attack-16.1.json`).
3. Rename it to `mitre_attack_enterprise.json` and place it in this directory (`datasets/`).

Alternatively, use the official TAXII 2.1 feed or workbench export — but note that the backend
only reads a **local file**. It never makes live network calls to ATT&CK services at runtime.

> **Important:** The mapper validates every technique ID it emits against this dataset.
> If this file is absent at startup, the service logs a warning and proceeds without generating
> MITRE mappings, preserving core detection functionality.

## Reference Datasets (Included in repository)

| File | Purpose | Description |
|------|---------|-------------|
| `suspicious_tlds.txt` | High-risk TLD list | Plain-text list of high-risk top-level domains (e.g., `.top`, `.xyz`, `.work`) used by URL analysis. |
| `homoglyph_map.json` | Confusable character mappings | JSON dictionary mapping lookalike unicode characters (Cyrillic, Greek, Latin) to standard ASCII characters for brand-spoofing detection. |
| `phishing_keywords.txt` | Keyword indicators | Reference vocabulary of urgency, financial lure, and credential solicitation patterns. |
