"""
Unit and integration tests for Orchestrator (Task 17).
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from agents.context import InvestigationContext
from agents.evidence_analyst import EvidenceAnalyst
from agents.incident_reporter import IncidentReporter
from agents.mitre_mapper import MitreMapperAgent
from agents.orchestrator import OrchestrationError, Orchestrator
from agents.threat_intel import ThreatIntelAgent
from app.schemas import AnalysisRequest, InvestigationResult
from detection import risk_scorer
from detection.safe_fetch import SafeFetchProxy
from detection.url_extractor import load_homoglyph_map, load_suspicious_tlds

_FIXTURES_DIR = Path(__file__).parent / "fixtures"
_DATASETS_DIR = Path(__file__).parent.parent.parent / "datasets"

MOCK_ATTACK_DATA = {
    "T1566.002": {
        "name": "Spearphishing Link",
        "tactic": "initial-access",
        "description": "Adversaries may send spearphishing emails with malicious links.",
    },
    "T1566.001": {
        "name": "Spearphishing Attachment",
        "tactic": "initial-access",
        "description": "Adversaries may send spearphishing emails with attachments.",
    },
}


@pytest.fixture
def tld_list() -> frozenset[str]:
    tld_path = _DATASETS_DIR / "suspicious_tlds.txt"
    if tld_path.exists():
        return load_suspicious_tlds(tld_path)
    return frozenset({"xyz", "top", "tk", "ml"})


@pytest.fixture
def homoglyph_map() -> dict[str, str]:
    hg_path = _DATASETS_DIR / "homoglyph_map.json"
    if hg_path.exists():
        return load_homoglyph_map(hg_path)
    return {"1": "l", "0": "o"}


@pytest.fixture
def sample_phishing_eml() -> str:
    return (_FIXTURES_DIR / "sample_phishing.eml").read_text(encoding="utf-8")


@pytest.fixture
def sample_benign_eml() -> str:
    return (_FIXTURES_DIR / "sample_benign.eml").read_text(encoding="utf-8")


def test_orchestrator_initialization(tld_list, homoglyph_map):
    """Verify Orchestrator initializes and stores injected dependencies."""
    mock_proxy = MagicMock(spec=SafeFetchProxy)
    orchestrator = Orchestrator(
        attack_data=MOCK_ATTACK_DATA,
        tld_list=tld_list,
        homoglyph_map=homoglyph_map,
        safe_fetch_proxy=mock_proxy,
    )

    assert orchestrator._attack_data == MOCK_ATTACK_DATA
    assert orchestrator._tld_list == tld_list
    assert orchestrator._homoglyph_map == homoglyph_map
    assert orchestrator._safe_fetch_proxy is mock_proxy


def test_orchestrator_initialization_defaults(tld_list, homoglyph_map):
    """Verify Orchestrator handles None attack_data and default safe_fetch_proxy."""
    orchestrator = Orchestrator(
        attack_data=None,
        tld_list=tld_list,
        homoglyph_map=homoglyph_map,
    )
    assert orchestrator._attack_data == {}
    assert orchestrator._safe_fetch_proxy is None


def test_orchestrator_e2e_phishing_email(tld_list, homoglyph_map, sample_phishing_eml):
    """End-to-end with phishing fixture returns InvestigationResult with risk_score > 0."""
    orchestrator = Orchestrator(
        attack_data=MOCK_ATTACK_DATA,
        tld_list=tld_list,
        homoglyph_map=homoglyph_map,
        safe_fetch_proxy=None,
    )
    request = AnalysisRequest(raw_email=sample_phishing_eml)
    result = orchestrator.run(request)

    assert isinstance(result, InvestigationResult)
    assert result.risk_score > 0
    assert result.risk_level in {"medium", "high", "critical"}
    assert result.verdict in {"suspicious", "malicious"}
    assert len(result.signals) > 0
    assert len(result.iocs) > 0
    assert len(result.recommended_actions) > 0
    assert "email" in result.summary


def test_orchestrator_e2e_benign_email(tld_list, homoglyph_map, sample_benign_eml):
    """End-to-end with benign fixture returns InvestigationResult with valid verdict."""
    orchestrator = Orchestrator(
        attack_data=MOCK_ATTACK_DATA,
        tld_list=tld_list,
        homoglyph_map=homoglyph_map,
        safe_fetch_proxy=None,
    )
    request = AnalysisRequest(raw_email=sample_benign_eml)
    result = orchestrator.run(request)

    assert isinstance(result, InvestigationResult)
    assert result.risk_score >= 0
    assert result.risk_level in {"low", "medium", "high", "critical"}
    assert result.verdict in {"benign", "suspicious", "malicious", "inconclusive"}


def test_orchestrator_e2e_url_submission(tld_list, homoglyph_map):
    """End-to-end with URL submission returns InvestigationResult."""
    orchestrator = Orchestrator(
        attack_data=MOCK_ATTACK_DATA,
        tld_list=tld_list,
        homoglyph_map=homoglyph_map,
        safe_fetch_proxy=None,
    )
    request = AnalysisRequest(url="http://paypa1-login.top/account")
    result = orchestrator.run(request)

    assert isinstance(result, InvestigationResult)
    assert result.risk_score > 0
    assert "URL" in result.summary
    assert any(ioc.type == "url" for ioc in result.iocs)


def test_orchestrator_execution_order_and_risk_scorer(tld_list, homoglyph_map):
    """
    Confirm stages run in exact order and risk_scorer.score is called as a plain module function.
    """
    order_log: list[str] = []

    orig_ea_run = EvidenceAnalyst.run
    orig_ti_run = ThreatIntelAgent.run
    orig_scorer = risk_scorer.score
    orig_mm_run = MitreMapperAgent.run
    orig_ir_run = IncidentReporter.run

    def tracked_ea_run(self, ctx):
        order_log.append("EvidenceAnalyst")
        return orig_ea_run(self, ctx)

    def tracked_ti_run(self, ctx):
        order_log.append("ThreatIntelAgent")
        return orig_ti_run(self, ctx)

    def tracked_score(signals):
        order_log.append("risk_scorer.score")
        return orig_scorer(signals)

    def tracked_mm_run(self, ctx):
        order_log.append("MitreMapperAgent")
        assert ctx.score_result is not None, "MitreMapperAgent must run AFTER risk_scorer"
        return orig_mm_run(self, ctx)

    def tracked_ir_run(self, ctx):
        order_log.append("IncidentReporter")
        assert ctx.score_result is not None, "IncidentReporter must run AFTER risk_scorer"
        return orig_ir_run(self, ctx)

    with (
        patch.object(EvidenceAnalyst, "run", side_effect=tracked_ea_run, autospec=True),
        patch.object(ThreatIntelAgent, "run", side_effect=tracked_ti_run, autospec=True),
        patch("agents.orchestrator.risk_scorer.score", side_effect=tracked_score),
        patch.object(MitreMapperAgent, "run", side_effect=tracked_mm_run, autospec=True),
        patch.object(IncidentReporter, "run", side_effect=tracked_ir_run, autospec=True),
    ):
        orchestrator = Orchestrator(
            attack_data=MOCK_ATTACK_DATA,
            tld_list=tld_list,
            homoglyph_map=homoglyph_map,
        )
        request = AnalysisRequest(url="https://example.com")
        result = orchestrator.run(request)
        assert result is not None

    expected_order = [
        "EvidenceAnalyst",
        "ThreatIntelAgent",
        "risk_scorer.score",
        "MitreMapperAgent",
        "IncidentReporter",
    ]
    assert order_log == expected_order


def test_orchestrator_shared_context_preservation(tld_list, homoglyph_map):
    """Verify that context is passed and updated across stages without data loss."""
    captured_contexts: list[InvestigationContext] = []

    orig_ir_run = IncidentReporter.run

    def capture_ir_run(self, ctx: InvestigationContext):
        captured_contexts.append(ctx)
        return orig_ir_run(self, ctx)

    with patch.object(IncidentReporter, "run", side_effect=capture_ir_run, autospec=True):
        orchestrator = Orchestrator(
            attack_data=MOCK_ATTACK_DATA,
            tld_list=tld_list,
            homoglyph_map=homoglyph_map,
        )
        request = AnalysisRequest(url="http://paypa1-update.top/login")
        result = orchestrator.run(request)

    assert len(captured_contexts) == 1
    ctx = captured_contexts[0]
    assert ctx.request is request
    assert len(ctx.raw_urls) > 0
    assert len(ctx.parsed_urls) > 0
    assert len(ctx.signals) > 0
    assert len(ctx.iocs) > 0
    assert ctx.score_result is not None
    assert ctx.result is result


def test_orchestrator_error_handling_raises_orchestration_error(tld_list, homoglyph_map):
    """Pipeline failures raise OrchestrationError."""
    orchestrator = Orchestrator(
        attack_data=MOCK_ATTACK_DATA,
        tld_list=tld_list,
        homoglyph_map=homoglyph_map,
    )

    with patch.object(EvidenceAnalyst, "run", side_effect=RuntimeError("Simulated stage error")):
        with pytest.raises(OrchestrationError, match="Pipeline orchestration failed"):
            orchestrator.run(AnalysisRequest(url="https://example.com"))


def test_orchestrator_invalid_request_type(tld_list, homoglyph_map):
    """Non-AnalysisRequest inputs raise OrchestrationError."""
    orchestrator = Orchestrator(
        attack_data=MOCK_ATTACK_DATA,
        tld_list=tld_list,
        homoglyph_map=homoglyph_map,
    )
    with pytest.raises(OrchestrationError, match="Expected AnalysisRequest instance"):
        orchestrator.run("not a valid request")  # type: ignore[arg-type]


def test_orchestrator_missing_result_raises_orchestration_error(tld_list, homoglyph_map):
    """If IncidentReporter fails to set ctx.result, raise OrchestrationError."""
    orchestrator = Orchestrator(
        attack_data=MOCK_ATTACK_DATA,
        tld_list=tld_list,
        homoglyph_map=homoglyph_map,
    )

    def bad_ir_run(self, ctx):
        ctx.result = None
        return ctx

    with patch.object(IncidentReporter, "run", side_effect=bad_ir_run, autospec=True):
        with pytest.raises(OrchestrationError, match="IncidentReporter finished without producing"):
            orchestrator.run(AnalysisRequest(url="https://example.com"))
