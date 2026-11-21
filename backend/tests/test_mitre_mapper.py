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
    # threat_intel.py
    "external_ti_lookup_failed",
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
        "external_ti_lookup_failed",  # Diagnostic/telemetry failure, not an adversary technique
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
