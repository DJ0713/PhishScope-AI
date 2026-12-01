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
#
# Signals that reflect standalone URL syntax/features (such as executable paths,
# URL obfuscation, redirect query parameters, or generic credential-harvesting paths)
# do not provide sufficient evidence of email spearphishing (T1566.002) or
# masquerading (T1036.005) on their own. They require email context (e.g., links
# delivered within an email) to warrant phishing technique attribution.
#
# EMAIL_REQUIRED_TECHNIQUES defines which technique IDs require email context
# (i.e., context.extracted_email is not None).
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
    # brand_impersonation_domain actively mimics a specific brand domain/identity.
    # T1036.005 (Masquerading) is justified even for standalone URLs as the domain
    # itself mimics the brand name. T1566.002 requires email context.
    "brand_impersonation_domain": ["T1036.005", "T1566.002"],
    # credential_path_lure: In an email, this indicates a spearphishing link.
    # Standalone, it is just a URL path pattern without delivery evidence.
    "credential_path_lure": ["T1566.002"],
    # dangerous_download_path: In an email, this indicates spearphishing with a link
    # to a direct executable. Standalone, it does not prove spearphishing or execution.
    "dangerous_download_path": ["T1566.002"],
    # obfuscated_url_path: Encoding in a URL path alone does not prove Masquerading
    # (T1036.005) or phishing. Left intentionally unmapped.
    # suspicious_query_redirect: In an email, open redirect links are used for evasion.
    "suspicious_query_redirect": ["T1566.002"],
}

# Technique mappings for specific signals that require an email delivery context
# (i.e. the URL was extracted from an email message) to be justified.
EMAIL_DELIVERY_REQUIRED_SIGNALS: set[str] = {
    "credential_path_lure",
    "dangerous_download_path",
    "suspicious_query_redirect",
}


def map_signals(
    signals: list[IndicatorSignal],
    attack_index: dict[str, dict[str, Any]],
    is_email_context: bool = True,
) -> list[MitreMapping]:
    """
    Map a list of IndicatorSignal objects to validated MitreMapping instances.

    For each signal:
    - Finds associated technique IDs in SIGNAL_TO_TECHNIQUES.
    - If the investigation is URL-only (not an email context), skips techniques
      that require email delivery evidence (such as T1566.002 for generic URL paths).
    - Validates that the technique ID exists in attack_index.
    - Omit any unvalidated or unknown technique ID.
    - Constructs MitreMapping with technique metadata and specific evidence.

    Returns deduplicated list of validated mappings preserving order.
    """
    if not signals or not attack_index:
        return []

    mappings: list[MitreMapping] = []
    seen: set[tuple[str, str]] = set()

    for sig in signals:
        technique_ids = SIGNAL_TO_TECHNIQUES.get(sig.id, [])
        for tech_id in technique_ids:
            # Check context requirement:
            # 1. Signals that strictly require email delivery context for spearphishing
            if not is_email_context and sig.id in EMAIL_DELIVERY_REQUIRED_SIGNALS:
                continue
            # 2. For brand_impersonation_domain, T1566.002 requires email delivery context,
            #    whereas T1036.005 (Masquerading) is valid standalone.
            if (
                not is_email_context
                and sig.id == "brand_impersonation_domain"
                and tech_id == "T1566.002"
            ):
                continue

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
