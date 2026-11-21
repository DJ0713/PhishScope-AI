"""
Incident reporter agent assembling the final InvestigationResult from context.

Constructs the output schema with verdict, risk level, summary, recommended actions,
signals, MITRE mappings, and extracted IOCs.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Literal

from agents.base import BaseAgent
from agents.context import InvestigationContext
from app.schemas import InvestigationResult
from app.schemas import Ioc as SchemaIoc
from app.schemas import Signal as SchemaSignal

_ACTION_RECOMMENDATIONS: dict[str, list[str]] = {
    "benign": [
        "No action required; monitor for recurrence",
    ],
    "suspicious": [
        "Review sender reputation",
        "Do not click links",
        "Verify with sender through a separate channel",
    ],
    "malicious": [
        "Quarantine email",
        "Block sender domain",
        "Report to security team",
    ],
    "inconclusive": [
        "Treat with caution",
        "Request additional evidence",
        "Escalate if in doubt",
    ],
}


def _generate_summary(
    verdict: str,
    risk_level: str,
    submission_type: Literal["email", "URL"],
    top_signals: list[SchemaSignal],
) -> str:
    """
    Generate a 2-3 sentence investigation summary.

    Describes verdict, risk_level, submission type, and top 3 signals by weight.
    """
    first_sentence = (
        f"Investigation of submitted {submission_type} concluded with a verdict of {verdict} "
        f"and {risk_level} risk level."
    )

    if top_signals:
        signal_descs = [f"{s.label} (weight {s.weight})" for s in top_signals[:3]]
        if len(signal_descs) == 1:
            signals_text = signal_descs[0]
        elif len(signal_descs) == 2:
            signals_text = f"{signal_descs[0]} and {signal_descs[1]}"
        else:
            signals_text = f"{signal_descs[0]}, {signal_descs[1]}, and {signal_descs[2]}"
        second_sentence = f"Primary indicators identified: {signals_text}."
    else:
        second_sentence = "No significant risk indicator signals were detected."

    if verdict == "malicious":
        third_sentence = "Immediate defensive response and containment actions are recommended."
    elif verdict == "suspicious":
        third_sentence = "Further analysis or manual verification is recommended before trust."
    elif verdict == "benign":
        third_sentence = "No malicious patterns or high-risk indicators were detected."
    else:
        third_sentence = "Evidence remains insufficient to render a definitive classification."

    return f"{first_sentence} {second_sentence} {third_sentence}"


class IncidentReporter(BaseAgent):
    """
    Agent responsible for assembling the final InvestigationResult.

    Reads context.score_result, context.signals, context.mitre_mappings,
    and context.iocs to produce a validated API response schema.
    """

    name: str = "IncidentReporter"

    def run(self, context: InvestigationContext) -> InvestigationContext:
        """
        Assemble and attach the InvestigationResult to context.result.

        Args:
            context: Current investigation context populated by prior pipeline stages.

        Returns:
            Updated InvestigationContext with context.result set.
        """
        # Submission type: email vs URL
        is_email = bool(context.request.raw_email)
        submission_type: Literal["email", "URL"] = "email" if is_email else "URL"

        # Determine scoring attributes from score_result if present, or fallback
        if context.score_result is not None:
            verdict = context.score_result.verdict
            risk_level = context.score_result.risk_level
            confidence = context.score_result.confidence
            risk_score = context.score_result.risk_score
        else:
            verdict = "inconclusive"
            risk_level = "low"
            confidence = "low"
            risk_score = 0

        # Convert IndicatorSignal dataclasses to API Schema Signal models
        schema_signals: list[SchemaSignal] = [
            SchemaSignal(
                id=s.id,
                label=s.label,
                weight=s.weight,
                evidence=s.evidence,
            )
            for s in context.signals
        ]

        # Convert Ioc dataclasses to API Schema Ioc models
        schema_iocs: list[SchemaIoc] = [
            SchemaIoc(
                type=ioc.type,  # type: ignore[arg-type]
                value=ioc.value,
            )
            for ioc in context.iocs
        ]

        # Select top 3 signals by descending weight
        sorted_signals = sorted(schema_signals, key=lambda s: s.weight, reverse=True)
        top_signals = sorted_signals[:3]

        # Generate summary (2-3 sentences)
        summary = _generate_summary(
            verdict=verdict,
            risk_level=risk_level,
            submission_type=submission_type,
            top_signals=top_signals,
        )

        # Recommended actions keyed to verdict
        recommended_actions = list(
            _ACTION_RECOMMENDATIONS.get(
                verdict,
                _ACTION_RECOMMENDATIONS["inconclusive"],
            )
        )

        # Assemble InvestigationResult
        result = InvestigationResult(
            id=str(uuid.uuid4()),
            analyzed_at=datetime.now(UTC).isoformat(),
            verdict=verdict,
            risk_level=risk_level,
            confidence=confidence,
            risk_score=risk_score,
            signals=schema_signals,
            mitre_mappings=list(context.mitre_mappings),
            iocs=schema_iocs,
            summary=summary,
            recommended_actions=recommended_actions,
        )

        context.result = result
        return context
