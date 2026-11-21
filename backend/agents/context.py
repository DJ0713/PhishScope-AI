"""
Investigation context carrying mutable state across agent execution stages.

Types are imported from detection.models (internal detection dataclasses) and
app.schemas (for AnalysisRequest, MitreMapping, and InvestigationResult).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from detection.models import (
    ExtractedEmail,
    IndicatorSignal,
    Ioc,
    ParsedUrl,
    ScoreResult,
)

if TYPE_CHECKING:
    from app.schemas import AnalysisRequest, InvestigationResult, MitreMapping


@dataclass
class InvestigationContext:
    """
    Mutable state passed sequentially through the investigation pipeline.

    Populated stage-by-stage:
    - request: The initial AnalysisRequest input.
    - extracted_email: Populated by EvidenceAnalyst if raw_email provided.
    - raw_urls: Raw URL strings extracted by EvidenceAnalyst.
    - parsed_urls: Structurally parsed URLs populated by ThreatIntelAgent.
    - signals: Indicator signals collected across ThreatIntel and detection analyzers.
    - iocs: Indicators of compromise collected by EvidenceAnalyst.
    - score_result: ScoreResult calculated by RiskScorer service.
    - mitre_mappings: Validated ATT&CK mappings populated by MitreMapperAgent.
    - result: Final InvestigationResult assembled by IncidentReporter.
    """

    request: AnalysisRequest
    extracted_email: ExtractedEmail | None = None
    raw_urls: list[str] = field(default_factory=list)
    parsed_urls: list[ParsedUrl] = field(default_factory=list)
    signals: list[IndicatorSignal] = field(default_factory=list)
    iocs: list[Ioc] = field(default_factory=list)
    score_result: ScoreResult | None = None
    mitre_mappings: list[MitreMapping] = field(default_factory=list)
    result: InvestigationResult | None = None
