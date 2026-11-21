"""
MITRE ATT&CK technique mapping interface.

Maps observed detection signal IDs to MITRE ATT&CK Enterprise technique IDs
and validates candidate techniques against an in-memory ATT&CK index.
"""

from __future__ import annotations

from typing import Any

from app.schemas import MitreMapping
from detection.models import IndicatorSignal

# ---------------------------------------------------------------------------
# Static signal-to-technique mapping
# ---------------------------------------------------------------------------

SIGNAL_TO_TECHNIQUES: dict[str, list[str]] = {
    "reply_to_mismatch": ["T1566.001", "T1566.002"],
    "brand_impersonation": ["T1566.001", "T1036.005"],
    "from_display_name_impersonation": ["T1566.001", "T1036.005"],
    "homoglyph_domain": ["T1566.002", "T1036.005"],
    "credential_request_body": ["T1598.003"],
    "ip_literal_url": ["T1566.002"],
    "urgency_language": ["T1566.001"],
    "high_risk_tld": ["T1566.002"],
    "http_scheme": ["T1566.002"],
    "excessive_subdomains": ["T1566.002"],
    "encoded_domain_chars": ["T1566.002", "T1036.005"],
    "excessive_url_domains": ["T1566.002"],
    "envelope_from_mismatch": ["T1566.001"],
}


def map_signals(
    signals: list[IndicatorSignal],
    attack_index: dict[str, dict[str, Any]],
) -> list[MitreMapping]:
    """
    Map a list of IndicatorSignal objects to validated MitreMapping instances.

    For each signal:
    - Finds associated technique IDs in SIGNAL_TO_TECHNIQUES.
    - Validates that the technique ID exists in attack_index.
    - Omit any unvalidated or unknown technique ID.
    - Constructs MitreMapping with technique metadata and signal evidence.

    Returns deduplicated list of validated mappings preserving order.
    """
    if not signals or not attack_index:
        return []

    mappings: list[MitreMapping] = []
    seen: set[tuple[str, str]] = set()

    for sig in signals:
        technique_ids = SIGNAL_TO_TECHNIQUES.get(sig.id, [])
        for tech_id in technique_ids:
            tech_data = attack_index.get(tech_id)
            if tech_data is None:
                continue

            name = tech_data.get("name", "Unknown Technique")
            tactic = tech_data.get("tactic", "Initial Access")
            evidence = sig.evidence.strip() or f"Triggered by indicator '{sig.label}'"

            dedup_key = (tech_id, evidence)
            if dedup_key not in seen:
                seen.add(dedup_key)
                mappings.append(
                    MitreMapping(
                        technique_id=tech_id,
                        technique_name=name,
                        tactic=tactic,
                        evidence=evidence,
                    )
                )

    return mappings
