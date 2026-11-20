"""
Risk scorer module for PhishScope AI.

Exposes a single pure function ``score()`` that accepts a list of
``IndicatorSignal`` objects and returns a ``ScoreResult`` containing:

- ``risk_score``  — clamped weighted sum (0–100)
- ``risk_level``  — magnitude band derived from score thresholds
- ``verdict``     — investigative conclusion considering score, signal types, and confidence
- ``confidence``  — derived from the number of contributing signals
"""

from __future__ import annotations

from detection.models import IndicatorSignal, ScoreResult

# Weight threshold that marks a signal as "high-weight" for verdict derivation.
_HIGH_WEIGHT_THRESHOLD: int = 20


def score(signals: list[IndicatorSignal]) -> ScoreResult:
    """
    Compute a ``ScoreResult`` from a list of ``IndicatorSignal`` objects.

    The function is deterministic and has no side effects.

    Args:
        signals: Zero or more ``IndicatorSignal`` instances produced by
                 detection modules or threat-intel agents.

    Returns:
        A frozen ``ScoreResult`` with ``risk_score``, ``risk_level``,
        ``verdict``, and ``confidence`` populated according to the rules
        defined in design §2.2.
    """
    # ── Risk score ────────────────────────────────────────────────────────────
    raw_sum: int = sum(s.weight for s in signals)
    risk_score: int = min(100, max(0, raw_sum))

    # ── Confidence ────────────────────────────────────────────────────────────
    signal_count = len(signals)
    if signal_count == 0:
        confidence = "low"
    elif signal_count <= 2:
        confidence = "medium"
    else:
        confidence = "high"

    # ── Risk level ────────────────────────────────────────────────────────────
    if risk_score <= 24:
        risk_level = "low"
    elif risk_score <= 49:
        risk_level = "medium"
    elif risk_score <= 74:
        risk_level = "high"
    else:
        risk_level = "critical"

    # ── Verdict (rules applied in priority order) ─────────────────────────────
    has_high_weight = any(s.weight >= _HIGH_WEIGHT_THRESHOLD for s in signals)

    if confidence == "low":
        # Rule 1: no signals at all → inconclusive
        verdict = "inconclusive"
    elif risk_score <= 14 and not has_high_weight:
        # Rule 2: low score, no high-weight signal → benign
        verdict = "benign"
    elif risk_score >= 50 and has_high_weight:
        # Rule 3: high score with at least one high-weight signal → malicious
        verdict = "malicious"
    elif 15 <= risk_score <= 49 and signal_count > 0:
        # Rule 4: moderate score with any signals → suspicious
        verdict = "suspicious"
    else:
        # Rule 5: fallback
        verdict = "inconclusive"

    return ScoreResult(
        risk_score=risk_score,
        risk_level=risk_level,  # type: ignore[arg-type]
        verdict=verdict,  # type: ignore[arg-type]
        confidence=confidence,  # type: ignore[arg-type]
    )
