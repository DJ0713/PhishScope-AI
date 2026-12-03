"""
Orchestrator for PhishScope AI multi-agent investigation pipeline.

Coordinates the complete analysis workflow in the exact sequence specified by the architecture:
1. EvidenceAnalyst: Static evidence and indicator extraction.
2. ThreatIntelAgent: URL parsing, structural signals, and approved external TI lookups.
3. Detection Analyzers & Risk Scorer: Header, body, and URL analyzers; deterministic scoring.
4. MitreMapperAgent: Mapping signals to validated ATT&CK techniques.
5. IncidentReporter: Assembling final InvestigationResult.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import TYPE_CHECKING, Any

from agents.context import InvestigationContext
from agents.evidence_analyst import EvidenceAnalyst
from agents.incident_reporter import IncidentReporter
from agents.mitre_mapper import MitreMapperAgent
from agents.providers import load_openphish_feed
from agents.threat_intel import ThreatIntelAgent
from app.schemas import AnalysisRequest, InvestigationResult
from detection import body_analyzer, header_analyzer, risk_scorer, url_analyzer

if TYPE_CHECKING:
    from detection.models import IndicatorSignal
    from detection.safe_fetch import SafeFetchProxy

logger = logging.getLogger(__name__)


class OrchestrationError(Exception):
    """Raised when an unrecoverable failure occurs during investigation orchestration."""


class Orchestrator:
    """
    Central pipeline coordinator for PhishScope AI.

    Instantiated with reference data and safe fetch proxy dependencies.
    Executes the multi-agent pipeline deterministically on an AnalysisRequest.
    """

    def __init__(
        self,
        attack_data: dict[str, dict[str, Any]] | None,
        tld_list: frozenset[str],
        homoglyph_map: dict[str, str],
        safe_fetch_proxy: SafeFetchProxy | None = None,
        google_safe_browsing_api_key: str = "",
        urlhaus_auth_key: str = "",
        phishtank_api_key: str = "",
        openphish_enabled: bool = True,
        openphish_feed_path: Path | None = None,
        openphish_feed: frozenset[str] | None = None,
    ) -> None:
        """
        Initialize Orchestrator with injected reference data and dependencies.

        Args:
            attack_data: In-memory ATT&CK index (dict mapping technique_id -> info).
            tld_list: Set of high-risk suspicious TLD strings.
            homoglyph_map: Mapping of Unicode confusable characters to ASCII.
            safe_fetch_proxy: Optional configured SafeFetchProxy instance.
            google_safe_browsing_api_key: Optional Google Safe Browsing v5 API key.
            urlhaus_auth_key: Optional URLhaus Auth-Key.
            phishtank_api_key: Optional PhishTank API key.
            openphish_enabled: Whether OpenPhish local feed lookup is enabled.
            openphish_feed_path: Optional path to local OpenPhish feed file.
            openphish_feed: Optional pre-loaded OpenPhish URL frozenset.
        """
        self._attack_data: dict[str, dict[str, Any]] = (
            attack_data if attack_data is not None else {}
        )
        self._tld_list: frozenset[str] = frozenset(tld_list)
        self._homoglyph_map: dict[str, str] = dict(homoglyph_map)
        self._safe_fetch_proxy: SafeFetchProxy | None = safe_fetch_proxy
        self._google_safe_browsing_api_key: str = google_safe_browsing_api_key.strip()
        self._urlhaus_auth_key: str = urlhaus_auth_key.strip()
        self._phishtank_api_key: str = phishtank_api_key.strip()
        self._openphish_enabled: bool = openphish_enabled
        self._openphish_feed_path: Path | None = openphish_feed_path
        if openphish_feed is not None:
            self._openphish_feed: frozenset[str] | None = openphish_feed
        elif openphish_enabled and openphish_feed_path is not None:
            self._openphish_feed = load_openphish_feed(openphish_feed_path)
        else:
            self._openphish_feed = None

    def run(self, request: AnalysisRequest) -> InvestigationResult:
        """
        Execute the full investigation pipeline for a given AnalysisRequest.

        Args:
            request: The validated AnalysisRequest (email or URL).

        Returns:
            The completed InvestigationResult.

        Raises:
            OrchestrationError: If any unhandled exception occurs in the pipeline,
                                or if input validation/pipeline invariants fail.
        """
        try:
            # Basic validation guard
            if not isinstance(request, AnalysisRequest):
                raise TypeError(f"Expected AnalysisRequest instance, got {type(request).__name__}")

            ctx = InvestigationContext(request=request)

            # Step 1 — Evidence extraction (EvidenceAnalyst agent)
            ctx = EvidenceAnalyst().run(ctx)

            # Step 2 — Threat intelligence enrichment (ThreatIntelAgent agent)
            ctx = ThreatIntelAgent(
                self._tld_list,
                self._homoglyph_map,
                self._safe_fetch_proxy,
                google_safe_browsing_api_key=self._google_safe_browsing_api_key,
                urlhaus_auth_key=self._urlhaus_auth_key,
                phishtank_api_key=self._phishtank_api_key,
                openphish_enabled=self._openphish_enabled,
                openphish_feed_path=self._openphish_feed_path,
                openphish_feed=self._openphish_feed,
            ).run(ctx)

            # Step 3 — Remaining detection + risk scoring (deterministic service, not an agent)
            # Gather existing signals (from Step 2 ThreatIntelAgent)
            all_signals: list[IndicatorSignal] = list(ctx.signals)
            seen_signal_keys: set[tuple[str, str]] = {(s.id, s.evidence) for s in all_signals}

            def _append_deduped(signals: list[IndicatorSignal]) -> None:
                for sig in signals:
                    key = (sig.id, sig.evidence)
                    if key not in seen_signal_keys:
                        seen_signal_keys.add(key)
                        all_signals.append(sig)

            # Run header and body analyzers if extracted_email is present
            if ctx.extracted_email is not None:
                _append_deduped(header_analyzer.analyze_headers(ctx.extracted_email))
                _append_deduped(body_analyzer.analyze_body(ctx.extracted_email))

            # Run url_analyzer for every parsed URL
            for parsed_url in ctx.parsed_urls:
                _append_deduped(url_analyzer.analyze_url(parsed_url))

            ctx.signals = all_signals
            ctx.score_result = risk_scorer.score(ctx.signals)

            # Step 4 — MITRE mapping (MitreMapperAgent agent)
            ctx = MitreMapperAgent(self._attack_data).run(ctx)

            # Step 5 — Report assembly (IncidentReporter agent)
            ctx = IncidentReporter().run(ctx)

            if ctx.result is None:
                raise OrchestrationError(
                    "IncidentReporter finished without producing an InvestigationResult."
                )

            return ctx.result

        except OrchestrationError:
            raise
        except Exception as exc:
            logger.exception("Investigation orchestration failed: %s", exc)
            raise OrchestrationError(f"Pipeline orchestration failed: {exc}") from exc
