"""
Unit tests for MITRE ATT&CK mapper (Task 19).

Verifies signal mapping logic, index validation, deduplication, unmapped signals,
and alignment with all detection module signals.
"""

from __future__ import annotations

from typing import Any

from detection.models import IndicatorSignal
from mitre.mapper import SIGNAL_TO_TECHNIQUES, map_signals

SAMPLE_ATTACK_INDEX: dict[str, dict[str, Any]] = {
    "T1566.001": {
        "name": "Spearphishing Attachment",
        "tactic": "Initial Access",
        "description": "Adversaries may send spearphishing emails with attachments.",
    },
    "T1566.002": {
        "name": "Spearphishing Link",
        "tactic": "Initial Access",
        "description": "Adversaries may send spearphishing emails with malicious links.",
    },
    "T1598.003": {
        "name": "Spearphishing for Information: Link",
        "tactic": "Reconnaissance",
        "description": "Adversaries may send phishing messages to gather sensitive information.",
    },
    "T1036.005": {
        "name": "Masquerading: Match Legitimate Name or Location",
        "tactic": "Defense Evasion",
        "description": "Adversaries may match or approximate legitimate names.",
    },
}

ALL_DETECTION_SIGNAL_IDS = {
    # body_analyzer.py
    "urgency_language",
    "credential_request_body",
    "excessive_url_domains",
    # header_analyzer.py
    "reply_to_mismatch",
    "from_display_name_impersonation",
    "envelope_from_mismatch",
    "missing_spf",
    "missing_dkim",
    "missing_dmarc",
    # url_analyzer.py
    "http_scheme",
    "excessive_subdomains",
    "homoglyph_domain",
    "high_risk_tld",
    "ip_literal_url",
    "encoded_domain_chars",
    "brand_impersonation_domain",
    "credential_path_lure",
    "dangerous_download_path",
    "obfuscated_url_path",
    "suspicious_query_redirect",
    # threat_intel.py
    "external_ti_lookup_failed",
    "google_safe_browsing_match",
    "urlhaus_match",
    "phishtank_match",
    "openphish_match",
}


def test_valid_signal_with_mocked_index_returns_correct_mapping():
    """Valid signal ID with matching candidate in index returns validated mapping."""
    signals = [
        IndicatorSignal(
            id="homoglyph_domain",
            label="Homoglyph characters in domain",
            weight=30,
            evidence="Domain 'xn--e1aybc.com' contains Cyrillic characters",
        )
    ]
    mappings = map_signals(signals, SAMPLE_ATTACK_INDEX)
    assert len(mappings) == 2
    tech_ids = {m.technique_id for m in mappings}
    assert tech_ids == {"T1566.002", "T1036.005"}
    assert all(
        m.evidence == "Domain 'xn--e1aybc.com' contains Cyrillic characters" for m in mappings
    )


def test_unknown_technique_id_in_static_map_is_skipped():
    """Candidate technique IDs not present in attack_index are omitted silently."""
    # Create partial index containing only T1566.002, not T1036.005
    partial_index = {
        "T1566.002": SAMPLE_ATTACK_INDEX["T1566.002"],
    }
    signals = [
        IndicatorSignal(
            id="homoglyph_domain",
            label="Homoglyph characters in domain",
            weight=30,
            evidence="paypa1.com",
        )
    ]
    mappings = map_signals(signals, partial_index)
    assert len(mappings) == 1
    assert mappings[0].technique_id == "T1566.002"


def test_signal_with_no_entry_in_static_map_returns_no_mapping():
    """Signals that are not in SIGNAL_TO_TECHNIQUES return no mappings."""
    signals = [
        IndicatorSignal(
            id="completely_unknown_signal",
            label="Unknown indicator",
            weight=10,
            evidence="some evidence",
        )
    ]
    mappings = map_signals(signals, SAMPLE_ATTACK_INDEX)
    assert mappings == []


def test_empty_signals_list_returns_empty_list():
    """Empty signal list returns empty mappings."""
    assert map_signals([], SAMPLE_ATTACK_INDEX) == []


def test_empty_attack_index_returns_empty_list():
    """Empty ATT&CK index returns empty mappings safely."""
    signals = [
        IndicatorSignal(
            id="urgency_language",
            label="Urgent",
            weight=10,
            evidence="Act immediately",
        )
    ]
    assert map_signals(signals, {}) == []


def test_duplicate_mappings_prevented():
    """Duplicate signals or techniques with identical evidence are deduplicated."""
    signals = [
        IndicatorSignal(
            id="urgency_language",
            label="Urgent 1",
            weight=10,
            evidence="Act immediately",
        ),
        IndicatorSignal(
            id="urgency_language",
            label="Urgent 2",
            weight=10,
            evidence="Act immediately",
        ),
    ]
    mappings = map_signals(signals, SAMPLE_ATTACK_INDEX)
    # Both map to T1566.001 with identical evidence -> only 1 mapping produced
    assert len(mappings) == 1
    assert mappings[0].technique_id == "T1566.001"


def test_multiple_signals_mapping():
    """Multiple distinct signals map to their corresponding techniques."""
    signals = [
        IndicatorSignal(
            id="credential_request_body",
            label="Credential request",
            weight=20,
            evidence="Password verification link",
        ),
        IndicatorSignal(
            id="envelope_from_mismatch",
            label="Envelope mismatch",
            weight=15,
            evidence="From: corp.com, Return-Path: spoof.com",
        ),
    ]
    mappings = map_signals(signals, SAMPLE_ATTACK_INDEX)
    tech_ids = [m.technique_id for m in mappings]
    assert tech_ids == ["T1598.003", "T1566.001"]


def test_from_display_name_impersonation_signal_mapping():
    """Verify from_display_name_impersonation maps to T1566.001 and T1036.005."""
    signals = [
        IndicatorSignal(
            id="from_display_name_impersonation",
            label="From display name impersonation",
            weight=25,
            evidence="Display name contains 'PayPal' but sending domain is 'evil.com'",
        )
    ]
    mappings = map_signals(signals, SAMPLE_ATTACK_INDEX)
    assert len(mappings) == 2
    assert {m.technique_id for m in mappings} == {"T1566.001", "T1036.005"}


def test_all_detection_signal_ids_accounted_for():
    """
    Every detection signal ID must either have an intentional mapping in SIGNAL_TO_TECHNIQUES
    or belong to the explicitly documented unmapped set (hygiene/informational signals).
    """
    intentionally_unmapped = {
        "missing_spf",  # Informational email authentication hygiene
        "missing_dkim",  # Informational email authentication hygiene
        "missing_dmarc",  # Informational email authentication hygiene
        "external_ti_lookup_failed",  # Diagnostic failure, not an adversary technique
        "obfuscated_url_path",  # Path encoding alone does not prove an adversary technique
        "google_safe_browsing_match",  # Reputation match alone does not prove a technique
        "urlhaus_match",  # Reputation match alone does not prove a technique
        "phishtank_match",  # Reputation match alone does not prove a technique
        "openphish_match",  # Reputation match alone does not prove a technique
    }

    for sig_id in ALL_DETECTION_SIGNAL_IDS:
        if sig_id in intentionally_unmapped:
            assert sig_id not in SIGNAL_TO_TECHNIQUES, (
                f"Signal {sig_id} is in intentionally_unmapped but found in SIGNAL_TO_TECHNIQUES"
            )
        else:
            assert sig_id in SIGNAL_TO_TECHNIQUES, (
                f"Signal {sig_id} is missing from SIGNAL_TO_TECHNIQUES and intentionally_unmapped"
            )
            # Ensure mapped candidate technique IDs are non-empty strings starting with T
            assert len(SIGNAL_TO_TECHNIQUES[sig_id]) > 0
            assert all(t.startswith("T") for t in SIGNAL_TO_TECHNIQUES[sig_id])


# ── Context-dependent URL vs Email MITRE mapping tests ───────────────────────


def test_url_only_investigation_suppresses_spearphishing_for_path_signals():
    """
    In a URL-only submission (is_email_context=False), standalone URL indicators
    like credential_path_lure, dangerous_download_path, and suspicious_query_redirect
    must not map to T1566.002 (Spearphishing Link).
    """
    signals = [
        IndicatorSignal(
            id="credential_path_lure",
            label="Credential path",
            weight=15,
            evidence="Path /login on untrusted domain",
        ),
        IndicatorSignal(
            id="dangerous_download_path",
            label="Executable download",
            weight=20,
            evidence="Path ends with .exe",
        ),
        IndicatorSignal(
            id="suspicious_query_redirect",
            label="Redirect param",
            weight=15,
            evidence="Redirects to external url",
        ),
    ]
    mappings = map_signals(signals, SAMPLE_ATTACK_INDEX, is_email_context=False)
    assert mappings == [], (
        "URL-only context must not map standalone path/redirect signals to T1566.002"
    )


def test_email_context_enables_spearphishing_for_path_signals():
    """
    When the investigation originates from an email (is_email_context=True),
    links with credential paths, executable downloads, or suspicious redirects
    genuinely represent Spearphishing Link (T1566.002).
    """
    signals = [
        IndicatorSignal(
            id="credential_path_lure",
            label="Credential path",
            weight=15,
            evidence="Path /login on untrusted domain",
        ),
        IndicatorSignal(
            id="dangerous_download_path",
            label="Executable download",
            weight=20,
            evidence="Path ends with .exe",
        ),
        IndicatorSignal(
            id="suspicious_query_redirect",
            label="Redirect param",
            weight=15,
            evidence="Redirects to external url",
        ),
    ]
    mappings = map_signals(signals, SAMPLE_ATTACK_INDEX, is_email_context=True)
    assert len(mappings) == 3
    assert all(m.technique_id == "T1566.002" for m in mappings)


def test_brand_impersonation_domain_mapping_in_url_vs_email_contexts():
    """
    brand_impersonation_domain always maps to T1036.005 (Masquerading) because the
    domain itself impersonates the brand. However, T1566.002 (Spearphishing Link)
    is only mapped when in an email context.
    """
    signals = [
        IndicatorSignal(
            id="brand_impersonation_domain",
            label="Brand impersonation",
            weight=20,
            evidence="paypal in subdomain of untrusted domain",
        )
    ]
    # URL-only context: maps to T1036.005 only
    url_mappings = map_signals(signals, SAMPLE_ATTACK_INDEX, is_email_context=False)
    assert len(url_mappings) == 1
    assert url_mappings[0].technique_id == "T1036.005"

    # Email context: maps to both T1036.005 and T1566.002
    email_mappings = map_signals(signals, SAMPLE_ATTACK_INDEX, is_email_context=True)
    assert len(email_mappings) == 2
    assert {m.technique_id for m in email_mappings} == {"T1036.005", "T1566.002"}


def test_obfuscated_url_path_produces_no_mapping():
    """
    obfuscated_url_path is intentionally unmapped because URL path encoding
    alone does not prove adversary masquerading or phishing.
    """
    signals = [
        IndicatorSignal(
            id="obfuscated_url_path",
            label="Obfuscated path",
            weight=15,
            evidence="Double URL encoding detected",
        )
    ]
    assert map_signals(signals, SAMPLE_ATTACK_INDEX, is_email_context=False) == []
    assert map_signals(signals, SAMPLE_ATTACK_INDEX, is_email_context=True) == []


def test_google_safe_browsing_match_produces_no_speculative_mapping():
    """
    A Google Safe Browsing URL reputation match alone must not generate
    speculative MITRE ATT&CK techniques in either URL-only or email contexts.
    """
    signals = [
        IndicatorSignal(
            id="google_safe_browsing_match",
            label="Confirmed Google Safe Browsing threat match",
            weight=50,
            evidence=(
                "Google Safe Browsing matched URL 'https://evil.example' "
                "for threat categories: MALWARE"
            ),
        )
    ]
    assert map_signals(signals, SAMPLE_ATTACK_INDEX, is_email_context=False) == []
    assert map_signals(signals, SAMPLE_ATTACK_INDEX, is_email_context=True) == []


def test_external_ti_lookup_failed_produces_no_mapping():
    """Provider lookup failures must never generate MITRE ATT&CK techniques."""
    signals = [
        IndicatorSignal(
            id="external_ti_lookup_failed",
            label="External threat intelligence lookup failed",
            weight=0,
            evidence="Google Safe Browsing lookup failed with HTTP 500",
        )
    ]
    assert map_signals(signals, SAMPLE_ATTACK_INDEX, is_email_context=False) == []
    assert map_signals(signals, SAMPLE_ATTACK_INDEX, is_email_context=True) == []


def test_multi_provider_ti_matches_produce_no_speculative_mapping():
    """URLhaus, PhishTank, and OpenPhish reputation matches alone emit no ATT&CK techniques."""
    signals = [
        IndicatorSignal(id="urlhaus_match", label="URLhaus", weight=50, evidence="URLhaus match"),
        IndicatorSignal(
            id="phishtank_match", label="PhishTank", weight=50, evidence="PhishTank match"
        ),
        IndicatorSignal(
            id="openphish_match", label="OpenPhish", weight=50, evidence="OpenPhish match"
        ),
    ]
    assert map_signals(signals, SAMPLE_ATTACK_INDEX, is_email_context=False) == []
    assert map_signals(signals, SAMPLE_ATTACK_INDEX, is_email_context=True) == []
