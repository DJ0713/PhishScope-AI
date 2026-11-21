"""
Tests for agents/mitre_mapper.py (Task 15 — MITRE Mapper Agent).

All tests use in-memory data and fixtures. No external network requests.
"""

from __future__ import annotations

import logging
from typing import Any

import pytest

from agents.context import InvestigationContext
from agents.mitre_mapper import MitreMapperAgent
from app.schemas import AnalysisRequest, MitreMapping
from detection.models import IndicatorSignal

# ---------------------------------------------------------------------------
# Test ATT&CK Mock Index
# ---------------------------------------------------------------------------

SAMPLE_ATTACK_INDEX: dict[str, dict[str, Any]] = {
    "T1566.001": {
        "name": "Spearphishing Attachment",
        "tactic": "Initial Access",
        "description": "Adversaries may send spearphishing emails with an attachment.",
    },
    "T1566.002": {
        "name": "Spearphishing Link",
        "tactic": "Initial Access",
        "description": "Adversaries may send spearphishing emails with a malicious link.",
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


class TestMitreMapperAgent:
    def test_constructor_and_dependencies(self) -> None:
        agent = MitreMapperAgent(SAMPLE_ATTACK_INDEX)
        assert agent.name == "MitreMapperAgent"
        assert agent.attack_data == SAMPLE_ATTACK_INDEX

        # Default empty dict
        default_agent = MitreMapperAgent()
        assert default_agent.attack_data == {}

    def test_valid_signal_mapping(self) -> None:
        agent = MitreMapperAgent(SAMPLE_ATTACK_INDEX)
        signal = IndicatorSignal(
            id="reply_to_mismatch",
            label="Reply-To mismatch detected",
            weight=20,
            evidence="From: sender@bank.com vs Reply-To: attacker@evil.com",
        )
        ctx = InvestigationContext(
            request=AnalysisRequest(raw_email="From: sender@bank.com"),
            signals=[signal],
        )

        result_ctx = agent.run(ctx)
        assert result_ctx is ctx

        technique_ids = [m.technique_id for m in result_ctx.mitre_mappings]
        # reply_to_mismatch maps to T1566.001 and T1566.002
        assert "T1566.001" in technique_ids
        assert "T1566.002" in technique_ids

        # Verify populated fields and evidence
        for mapping in result_ctx.mitre_mappings:
            assert isinstance(mapping, MitreMapping)
            assert mapping.evidence == signal.evidence
            assert mapping.tactic == "Initial Access"
            assert mapping.technique_name in (
                "Spearphishing Attachment",
                "Spearphishing Link",
            )

    def test_multiple_signals_mapping(self) -> None:
        agent = MitreMapperAgent(SAMPLE_ATTACK_INDEX)
        signals = [
            IndicatorSignal(
                id="homoglyph_domain",
                label="Homoglyph characters in domain",
                weight=30,
                evidence="Domain 'аpple.com' contains lookalike character",
            ),
            IndicatorSignal(
                id="credential_request_body",
                label="Credential request in body",
                weight=20,
                evidence="Matched credential keyword 'password'",
            ),
        ]
        ctx = InvestigationContext(
            request=AnalysisRequest(url="https://аpple.com"),
            signals=signals,
        )

        agent.run(ctx)

        technique_ids = {m.technique_id for m in ctx.mitre_mappings}
        # homoglyph_domain maps to T1566.002, T1036.005
        # credential_request_body maps to T1598.003
        assert "T1566.002" in technique_ids
        assert "T1036.005" in technique_ids
        assert "T1598.003" in technique_ids

    def test_duplicate_mapping_prevention(self) -> None:
        agent = MitreMapperAgent(SAMPLE_ATTACK_INDEX)
        signal = IndicatorSignal(
            id="urgency_language",
            label="Urgency language",
            weight=10,
            evidence="Immediate action required",
        )
        existing_mapping = MitreMapping(
            technique_id="T1566.001",
            technique_name="Spearphishing Attachment",
            tactic="Initial Access",
            evidence="Immediate action required",
        )
        ctx = InvestigationContext(
            request=AnalysisRequest(raw_email="urgent"),
            signals=[signal],
            mitre_mappings=[existing_mapping],
        )

        agent.run(ctx)

        # Mapping with same technique_id and evidence should not be duplicated
        matches = [m for m in ctx.mitre_mappings if m.technique_id == "T1566.001"]
        assert len(matches) == 1

    def test_empty_signals_returns_context_unchanged(self) -> None:
        agent = MitreMapperAgent(SAMPLE_ATTACK_INDEX)
        ctx = InvestigationContext(
            request=AnalysisRequest(url="https://clean.org"),
            signals=[],
        )

        agent.run(ctx)
        assert ctx.mitre_mappings == []

    def test_missing_or_empty_attack_index_yields_no_mappings(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        agent = MitreMapperAgent(attack_data={})
        signal = IndicatorSignal(
            id="reply_to_mismatch",
            label="Reply-To mismatch",
            weight=20,
            evidence="From != Reply-To",
        )
        ctx = InvestigationContext(
            request=AnalysisRequest(raw_email="test"),
            signals=[signal],
        )

        with caplog.at_level(logging.WARNING):
            agent.run(ctx)

        assert ctx.mitre_mappings == []
        assert "ATT&CK dataset index is empty or unavailable" in caplog.text

    def test_unmapped_signal_logs_warning_and_does_not_abort(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        agent = MitreMapperAgent(SAMPLE_ATTACK_INDEX)
        signal = IndicatorSignal(
            id="unmapped_custom_signal",
            label="Custom signal",
            weight=5,
            evidence="Custom evidence",
        )
        ctx = InvestigationContext(
            request=AnalysisRequest(url="https://clean.org"),
            signals=[signal],
        )

        with caplog.at_level(logging.WARNING):
            agent.run(ctx)

        assert ctx.mitre_mappings == []
        assert (
            "No MITRE ATT&CK mapping definition for signal 'unmapped_custom_signal'" in caplog.text
        )

    def test_unvalidated_technique_id_omitted_without_error(self) -> None:
        # Partial index missing T1036.005
        limited_index = {
            "T1566.002": {
                "name": "Spearphishing Link",
                "tactic": "Initial Access",
            }
        }
        agent = MitreMapperAgent(limited_index)
        signal = IndicatorSignal(
            id="homoglyph_domain",  # defined as ["T1566.002", "T1036.005"]
            label="Homoglyph",
            weight=30,
            evidence="Lookalike character",
        )
        ctx = InvestigationContext(
            request=AnalysisRequest(url="https://lookalike.com"),
            signals=[signal],
        )

        agent.run(ctx)

        technique_ids = [m.technique_id for m in ctx.mitre_mappings]
        assert technique_ids == ["T1566.002"]
        assert "T1036.005" not in technique_ids

    def test_preserves_other_context_fields(self) -> None:
        agent = MitreMapperAgent(SAMPLE_ATTACK_INDEX)
        ctx = InvestigationContext(
            request=AnalysisRequest(url="https://example.com"),
            raw_urls=["https://example.com"],
            signals=[
                IndicatorSignal(
                    id="high_risk_tld",
                    label="High-risk TLD",
                    weight=20,
                    evidence="example.xyz uses high-risk TLD",
                )
            ],
        )

        agent.run(ctx)

        assert ctx.raw_urls == ["https://example.com"]
        assert len(ctx.signals) == 1
        assert len(ctx.mitre_mappings) == 1
