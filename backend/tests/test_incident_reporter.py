"""
Unit tests for IncidentReporter agent (Task 16).
"""

from __future__ import annotations

import uuid
from datetime import datetime

from agents.context import InvestigationContext
from agents.incident_reporter import IncidentReporter
from app.schemas import AnalysisRequest, MitreMapping
from detection.models import IndicatorSignal, Ioc, ScoreResult


def test_incident_reporter_malicious_email():
    """Verify malicious email investigation produces expected schema fields and actions."""
    req = AnalysisRequest(raw_email="From: attacker@evil.com\nSubject: Urgent\n\nClick here")
    signals = [
        IndicatorSignal(id="SIG_URGENT", label="Urgent language", weight=15, evidence="Urgent"),
        IndicatorSignal(
            id="SIG_HOMOGLYPH", label="Homoglyph domain", weight=30, evidence="evíl.com"
        ),
        IndicatorSignal(id="SIG_AUTH_FAIL", label="SPF fail", weight=25, evidence="spf=fail"),
        IndicatorSignal(id="SIG_SUSP_TLD", label="High-risk TLD", weight=10, evidence=".top"),
    ]
    iocs = [
        Ioc(type="email_address", value="attacker@evil.com"),
        Ioc(type="domain", value="evil.com"),
    ]
    mitre_mappings = [
        MitreMapping(
            technique_id="T1566.002",
            technique_name="Spearphishing Link",
            tactic="Initial Access",
            evidence="SIG_HOMOGLYPH",
        )
    ]
    score_res = ScoreResult(
        risk_score=80,
        risk_level="critical",
        verdict="malicious",
        confidence="high",
    )

    ctx = InvestigationContext(
        request=req,
        signals=signals,
        iocs=iocs,
        mitre_mappings=mitre_mappings,
        score_result=score_res,
    )

    reporter = IncidentReporter()
    res_ctx = reporter.run(ctx)

    assert res_ctx is ctx
    assert res_ctx.result is not None
    result = res_ctx.result

    # Basic metadata
    uuid_obj = uuid.UUID(result.id)
    assert uuid_obj.version == 4
    parsed_date = datetime.fromisoformat(result.analyzed_at)
    assert parsed_date is not None

    # Scores and classifications
    assert result.verdict == "malicious"
    assert result.risk_level == "critical"
    assert result.confidence == "high"
    assert result.risk_score == 80

    # Signals, mappings, IOCs
    assert len(result.signals) == 4
    assert result.signals[0].id == "SIG_URGENT"
    assert len(result.mitre_mappings) == 1
    assert result.mitre_mappings[0].technique_id == "T1566.002"
    assert len(result.iocs) == 2
    assert result.iocs[0].value == "attacker@evil.com"

    # Recommended actions
    assert result.recommended_actions == [
        "Quarantine email",
        "Block sender domain",
        "Report to security team",
    ]

    # Summary
    assert "email" in result.summary
    assert "malicious" in result.summary
    assert "critical" in result.summary
    # Top 3 signals: Homoglyph domain (30), SPF fail (25), Urgent language (15)
    assert "Homoglyph domain" in result.summary
    assert "SPF fail" in result.summary
    assert "Urgent language" in result.summary
    # High-risk TLD (10) was 4th, so should not be in the top 3 list
    assert "High-risk TLD" not in result.summary
    # Sentence count: exactly 3 sentences
    sentences = [s.strip() for s in result.summary.split(".") if s.strip()]
    assert len(sentences) == 3


def test_incident_reporter_suspicious_url():
    """Verify suspicious URL investigation produces expected actions and URL summary."""
    req = AnalysisRequest(url="https://paypa1.com/login")
    signals = [
        IndicatorSignal(
            id="SIG_HOMOGLYPH", label="Homoglyph domain", weight=30, evidence="paypa1.com"
        ),
    ]
    iocs = [
        Ioc(type="url", value="https://paypa1.com/login"),
    ]
    score_res = ScoreResult(
        risk_score=30,
        risk_level="medium",
        verdict="suspicious",
        confidence="medium",
    )

    ctx = InvestigationContext(
        request=req,
        signals=signals,
        iocs=iocs,
        score_result=score_res,
    )

    reporter = IncidentReporter()
    res_ctx = reporter.run(ctx)
    result = res_ctx.result
    assert result is not None

    assert result.verdict == "suspicious"
    assert result.risk_level == "medium"
    assert result.confidence == "medium"
    assert result.risk_score == 30
    assert result.recommended_actions == [
        "Review sender reputation",
        "Do not click links",
        "Verify with sender through a separate channel",
    ]
    assert "URL" in result.summary
    assert "suspicious" in result.summary
    assert "medium" in result.summary
    assert "Homoglyph domain" in result.summary
    sentences = [s.strip() for s in result.summary.split(".") if s.strip()]
    assert len(sentences) == 3


def test_incident_reporter_benign():
    """Verify benign investigation produces appropriate recommended actions."""
    req = AnalysisRequest(raw_email="From: newsletter@legit.com\nSubject: Hi\n\nHello")
    score_res = ScoreResult(
        risk_score=0,
        risk_level="low",
        verdict="benign",
        confidence="high",
    )

    ctx = InvestigationContext(
        request=req,
        score_result=score_res,
    )

    reporter = IncidentReporter()
    res_ctx = reporter.run(ctx)
    result = res_ctx.result
    assert result is not None

    assert result.verdict == "benign"
    assert result.risk_level == "low"
    assert result.confidence == "high"
    assert result.risk_score == 0
    assert result.recommended_actions == [
        "No action required; monitor for recurrence",
    ]
    assert "benign" in result.summary
    assert "low risk level" in result.summary
    assert "No significant risk indicator signals were detected." in result.summary
    sentences = [s.strip() for s in result.summary.split(".") if s.strip()]
    assert len(sentences) == 3


def test_incident_reporter_inconclusive_and_fallback():
    """Verify fallback handling when score_result is None or inconclusive."""
    req = AnalysisRequest(url="https://example.com")
    ctx = InvestigationContext(request=req)

    reporter = IncidentReporter()
    res_ctx = reporter.run(ctx)
    result = res_ctx.result
    assert result is not None

    assert result.verdict == "inconclusive"
    assert result.risk_level == "low"
    assert result.confidence == "low"
    assert result.risk_score == 0
    assert result.recommended_actions == [
        "Treat with caution",
        "Request additional evidence",
        "Escalate if in doubt",
    ]
    assert "inconclusive" in result.summary
    sentences = [s.strip() for s in result.summary.split(".") if s.strip()]
    assert len(sentences) == 3


def test_incident_reporter_two_signals_summary():
    """Verify summary generation when exactly 2 signals are present."""
    req = AnalysisRequest(url="https://suspicious-site.com")
    signals = [
        IndicatorSignal(id="SIG_1", label="Signal One", weight=20, evidence="ev1"),
        IndicatorSignal(id="SIG_2", label="Signal Two", weight=10, evidence="ev2"),
    ]
    score_res = ScoreResult(
        risk_score=30,
        risk_level="medium",
        verdict="suspicious",
        confidence="medium",
    )
    ctx = InvestigationContext(request=req, signals=signals, score_result=score_res)

    reporter = IncidentReporter()
    res_ctx = reporter.run(ctx)
    result = res_ctx.result
    assert result is not None
    assert "Signal One (weight 20) and Signal Two (weight 10)" in result.summary
