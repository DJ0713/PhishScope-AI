"""
Tests for agents/evidence_analyst.py (Task 13 — Evidence Analyst Agent).
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

from agents.context import InvestigationContext
from agents.evidence_analyst import EvidenceAnalyst
from app.schemas import AnalysisRequest

FIXTURES_DIR = Path(__file__).parent / "fixtures"
SAMPLE_PHISHING = (FIXTURES_DIR / "sample_phishing.eml").read_text(encoding="utf-8")
SAMPLE_BENIGN = (FIXTURES_DIR / "sample_benign.eml").read_text(encoding="utf-8")


class TestEvidenceAnalyst:
    def test_parses_phishing_email_and_extracts_evidence(self) -> None:
        analyst = EvidenceAnalyst()
        assert analyst.name == "EvidenceAnalyst"

        req = AnalysisRequest(raw_email=SAMPLE_PHISHING)
        ctx = InvestigationContext(request=req)

        result_ctx = analyst.run(ctx)
        assert result_ctx is ctx

        # Extracted email check
        assert result_ctx.extracted_email is not None
        assert "paypa1-secure.com" in result_ctx.extracted_email.sender
        assert result_ctx.extracted_email.reply_to is not None

        # raw_urls check
        assert len(result_ctx.raw_urls) > 0
        assert any("paypa1-secure.xyz" in u for u in result_ctx.raw_urls)

        # IOCs check
        assert len(result_ctx.iocs) > 0
        ioc_types = {ioc.type for ioc in result_ctx.iocs}
        assert "url" in ioc_types
        assert "domain" in ioc_types
        assert "email_address" in ioc_types

    def test_parses_benign_email(self) -> None:
        analyst = EvidenceAnalyst()
        req = AnalysisRequest(raw_email=SAMPLE_BENIGN)
        ctx = InvestigationContext(request=req)

        analyst.run(ctx)

        assert ctx.extracted_email is not None
        assert "alice.johnson@acme-corp.com" in ctx.extracted_email.sender
        assert len(ctx.iocs) > 0
        assert any(
            ioc.type == "email_address" and "alice.johnson@acme-corp.com" in ioc.value
            for ioc in ctx.iocs
        )

    def test_handles_url_submission(self) -> None:
        analyst = EvidenceAnalyst()
        req = AnalysisRequest(url="https://evil-phish.xyz/login?account=update")
        ctx = InvestigationContext(request=req)

        analyst.run(ctx)

        assert ctx.extracted_email is None
        assert ctx.raw_urls == ["https://evil-phish.xyz/login?account=update"]

        ioc_values = {(ioc.type, ioc.value) for ioc in ctx.iocs}
        assert ("url", "https://evil-phish.xyz/login?account=update") in ioc_values
        assert ("domain", "evil-phish.xyz") in ioc_values

    def test_handles_ip_literal_url_submission(self) -> None:
        analyst = EvidenceAnalyst()
        req = AnalysisRequest(url="https://192.168.1.50:8080/admin")
        ctx = InvestigationContext(request=req)

        analyst.run(ctx)

        assert ctx.raw_urls == ["https://192.168.1.50:8080/admin"]
        ioc_values = {(ioc.type, ioc.value) for ioc in ctx.iocs}
        assert ("url", "https://192.168.1.50:8080/admin") in ioc_values
        assert ("ip_address", "192.168.1.50") in ioc_values

    def test_preserves_existing_context_and_avoids_duplicates(self) -> None:
        analyst = EvidenceAnalyst()
        req = AnalysisRequest(url="https://example.com/test")
        ctx = InvestigationContext(request=req)

        # Pre-seed with existing URL and signal
        ctx.raw_urls.append("https://example.com/test")
        from detection.models import Ioc

        ctx.iocs.append(Ioc(type="url", value="https://example.com/test"))

        analyst.run(ctx)

        # No duplicate raw_urls
        assert ctx.raw_urls == ["https://example.com/test"]
        # No duplicate IOCs
        matching_iocs = [
            i for i in ctx.iocs if i.type == "url" and i.value == "https://example.com/test"
        ]
        assert len(matching_iocs) == 1

    def test_does_not_call_parse_url(self) -> None:
        """Requirement 13.2: EvidenceAnalyst must NOT call url_extractor.parse_url()."""
        analyst = EvidenceAnalyst()
        req = AnalysisRequest(url="https://suspect.top/login")
        ctx = InvestigationContext(request=req)

        with patch("detection.url_extractor.parse_url") as mock_parse:
            analyst.run(ctx)
            mock_parse.assert_not_called()

        req_email = AnalysisRequest(raw_email=SAMPLE_PHISHING)
        ctx_email = InvestigationContext(request=req_email)
        with patch("detection.url_extractor.parse_url") as mock_parse:
            analyst.run(ctx_email)
            mock_parse.assert_not_called()
