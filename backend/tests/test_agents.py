"""
Tests for agents/context.py and agents/base.py (Task 12 — Agent Infrastructure).
"""

from __future__ import annotations

import pytest

from agents.base import BaseAgent
from agents.context import InvestigationContext
from app.schemas import AnalysisRequest
from detection.models import (
    ExtractedEmail,
    IndicatorSignal,
    Ioc,
    ParsedUrl,
    ScoreResult,
)

# ---------------------------------------------------------------------------
# InvestigationContext Tests
# ---------------------------------------------------------------------------


class TestInvestigationContext:
    def test_context_initialization_with_email_request(self) -> None:
        req = AnalysisRequest(raw_email="Subject: Test\n\nHello")
        ctx = InvestigationContext(request=req)

        assert ctx.request == req
        assert ctx.extracted_email is None
        assert ctx.raw_urls == []
        assert ctx.parsed_urls == []
        assert ctx.signals == []
        assert ctx.iocs == []
        assert ctx.score_result is None
        assert ctx.mitre_mappings == []
        assert ctx.result is None

    def test_context_initialization_with_url_request(self) -> None:
        req = AnalysisRequest(url="https://suspicious.xyz/login")
        ctx = InvestigationContext(request=req)

        assert ctx.request == req
        assert ctx.raw_urls == []
        assert ctx.parsed_urls == []

    def test_context_field_population(self) -> None:
        req = AnalysisRequest(raw_email="From: a@b.com\n\nTest")
        ctx = InvestigationContext(request=req)

        # Populate extracted email
        email = ExtractedEmail(
            sender="a@b.com",
            reply_to=None,
            recipients=["target@example.com"],
            subject="Test",
            date="2026-11-20",
            message_id="<123@b.com>",
            headers={"from": "a@b.com"},
            body_text="Test",
            body_html=None,
            urls=["https://test.com"],
            domains=["test.com"],
            ip_addresses=[],
            email_addresses=["a@b.com"],
            spf_header=None,
            dkim_header=None,
            dmarc_header=None,
        )
        ctx.extracted_email = email
        assert ctx.extracted_email.sender == "a@b.com"

        # Populate raw_urls
        ctx.raw_urls.append("https://test.com")
        assert ctx.raw_urls == ["https://test.com"]

        # Populate parsed_urls
        parsed = ParsedUrl(
            raw="https://test.com",
            scheme="https",
            registrable_domain="test.com",
            full_host="test.com",
            path="",
            query="",
            has_homoglyph=False,
            has_high_risk_tld=False,
            has_ip_literal=False,
            subdomain_count=0,
            has_encoded_domain=False,
        )
        ctx.parsed_urls.append(parsed)
        assert len(ctx.parsed_urls) == 1
        assert ctx.parsed_urls[0].registrable_domain == "test.com"

        # Populate signals
        sig = IndicatorSignal(
            id="test_signal",
            label="Test Signal",
            weight=10,
            evidence="Observed test evidence",
        )
        ctx.signals.append(sig)
        assert len(ctx.signals) == 1
        assert ctx.signals[0].weight == 10

        # Populate iocs
        ioc = Ioc(type="domain", value="test.com")
        ctx.iocs.append(ioc)
        assert len(ctx.iocs) == 1
        assert ctx.iocs[0].type == "domain"

        # Populate score_result
        score = ScoreResult(
            risk_score=25,
            risk_level="medium",
            verdict="suspicious",
            confidence="medium",
        )
        ctx.score_result = score
        assert ctx.score_result.verdict == "suspicious"


# ---------------------------------------------------------------------------
# BaseAgent Tests
# ---------------------------------------------------------------------------


class ConcreteTestAgent(BaseAgent):
    name = "TestAgent"

    def run(self, context: InvestigationContext) -> InvestigationContext:
        context.raw_urls.append("https://appended-by-agent.com")
        return context


class IncompleteTestAgent(BaseAgent):
    # Does not implement run()
    name = "IncompleteAgent"


class TestBaseAgent:
    def test_cannot_instantiate_abstract_base_agent(self) -> None:
        with pytest.raises(TypeError, match="Can't instantiate abstract class"):
            BaseAgent()  # type: ignore[abstract]

    def test_cannot_instantiate_agent_without_run(self) -> None:
        with pytest.raises(TypeError, match="Can't instantiate abstract class"):
            IncompleteTestAgent()  # type: ignore[abstract]

    def test_concrete_agent_implements_interface(self) -> None:
        agent = ConcreteTestAgent()
        assert agent.name == "TestAgent"

        req = AnalysisRequest(raw_email="Subject: Test\n\nBody")
        ctx = InvestigationContext(request=req)
        assert ctx.raw_urls == []

        returned_ctx = agent.run(ctx)
        assert returned_ctx is ctx
        assert ctx.raw_urls == ["https://appended-by-agent.com"]
