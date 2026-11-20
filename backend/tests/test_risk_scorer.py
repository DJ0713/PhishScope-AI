"""
Tests for detection/risk_scorer.py.

Covers:
- risk_score always in [0, 100]
- risk_level threshold boundaries
- all three confidence levels
- all four verdict values
- empty-signal base case
"""

from __future__ import annotations

import pytest

from detection.models import IndicatorSignal, ScoreResult
from detection.risk_scorer import score

# ── Helper ────────────────────────────────────────────────────────────────────


def make_signal(weight: int, *, signal_id: str = "test_signal") -> IndicatorSignal:
    """Create a minimal IndicatorSignal with the given weight."""
    return IndicatorSignal(
        id=signal_id,
        label=f"Test signal (weight={weight})",
        weight=weight,
        evidence=f"Synthetic evidence for weight={weight}",
    )


# ── Empty / base case ─────────────────────────────────────────────────────────


def test_empty_signals_returns_zero_score_inconclusive_low() -> None:
    result = score([])
    assert result == ScoreResult(
        risk_score=0,
        risk_level="low",
        verdict="inconclusive",
        confidence="low",
    )


# ── risk_score clamping ───────────────────────────────────────────────────────


def test_risk_score_minimum_is_zero() -> None:
    # Weights are always non-negative in practice; verify zero-weight signals don't go negative.
    result = score([make_signal(0)])
    assert result.risk_score == 0


def test_risk_score_maximum_is_100() -> None:
    # Weights that sum well above 100 must be clamped.
    signals = [make_signal(60), make_signal(60)]
    result = score(signals)
    assert result.risk_score == 100


def test_risk_score_exact_sum_below_cap() -> None:
    signals = [make_signal(10), make_signal(15)]
    result = score(signals)
    assert result.risk_score == 25


def test_risk_score_always_in_valid_range() -> None:
    for total_weight in range(0, 201, 5):
        result = score([make_signal(total_weight)])
        assert 0 <= result.risk_score <= 100, (
            f"risk_score={result.risk_score} out of range for weight={total_weight}"
        )


# ── risk_level thresholds ─────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "weight,expected_level",
    [
        (0, "low"),  # score = 0  → low
        (24, "low"),  # score = 24 → low (boundary)
        (25, "medium"),  # score = 25 → medium (boundary)
        (49, "medium"),  # score = 49 → medium (boundary)
        (50, "high"),  # score = 50 → high (boundary)
        (74, "high"),  # score = 74 → high (boundary)
        (75, "critical"),  # score = 75 → critical (boundary)
        (100, "critical"),  # score = 100 → critical (boundary)
    ],
)
def test_risk_level_boundaries(weight: int, expected_level: str) -> None:
    # Use a single signal whose weight equals the target score so the sum is exact.
    # For weight=0 we still pass one signal but expect score=0 → confidence=medium,
    # verdict=inconclusive — only risk_level is asserted here.
    signals = [] if weight == 0 else [make_signal(weight)]
    result = score(signals)
    assert result.risk_level == expected_level, (
        f"Expected risk_level={expected_level!r} for score={result.risk_score}, "
        f"got {result.risk_level!r}"
    )


# ── Confidence levels ─────────────────────────────────────────────────────────


def test_confidence_low_for_zero_signals() -> None:
    assert score([]).confidence == "low"


def test_confidence_medium_for_one_signal() -> None:
    assert score([make_signal(5)]).confidence == "medium"


def test_confidence_medium_for_two_signals() -> None:
    assert score([make_signal(5), make_signal(5)]).confidence == "medium"


def test_confidence_high_for_three_signals() -> None:
    assert score([make_signal(5), make_signal(5), make_signal(5)]).confidence == "high"


def test_confidence_high_for_many_signals() -> None:
    signals = [make_signal(5, signal_id=f"sig_{i}") for i in range(10)]
    assert score(signals).confidence == "high"


# ── Verdict values ────────────────────────────────────────────────────────────


def test_verdict_inconclusive_for_empty_signals() -> None:
    assert score([]).verdict == "inconclusive"


def test_verdict_benign_low_weight_signals() -> None:
    # Total = 7, no signal ≥ 20 → benign
    result = score([make_signal(5), make_signal(2)])
    assert result.risk_score <= 14
    assert result.verdict == "benign"


def test_verdict_benign_single_low_weight_signal() -> None:
    # Score = 10, no high-weight signal → benign
    result = score([make_signal(10)])
    assert result.verdict == "benign"


def test_verdict_benign_boundary_score_14() -> None:
    # Score exactly 14 with low-weight signals → benign
    result = score([make_signal(7), make_signal(7)])
    assert result.risk_score == 14
    assert result.verdict == "benign"


def test_verdict_suspicious_score_15() -> None:
    # Score = 15, single low-weight signal → suspicious
    result = score([make_signal(15)])
    assert result.risk_score == 15
    assert result.verdict == "suspicious"


def test_verdict_suspicious_mid_range() -> None:
    # Score = 30 with only low-weight signals → suspicious
    result = score([make_signal(10), make_signal(10), make_signal(10)])
    assert 15 <= result.risk_score <= 49
    assert result.verdict == "suspicious"


def test_verdict_suspicious_boundary_score_49() -> None:
    # Score = 49 with signals, but none ≥ 20 → suspicious
    # (49 < 50, so malicious rule doesn't fire; 49 >= 15 and signals present → suspicious)
    result = score(
        [make_signal(10), make_signal(10), make_signal(10), make_signal(10), make_signal(9)]
    )
    assert result.risk_score == 49
    assert result.verdict == "suspicious"


def test_verdict_malicious_score_50_with_high_weight_signal() -> None:
    # Score = 50 with one signal ≥ 20 → malicious
    result = score([make_signal(30), make_signal(20)])
    assert result.risk_score == 50
    assert result.verdict == "malicious"


def test_verdict_malicious_high_score() -> None:
    # Score = 75 (capped) with high-weight signal → malicious
    result = score([make_signal(50), make_signal(30)])
    assert result.risk_score == 80
    assert result.verdict == "malicious"


def test_verdict_inconclusive_high_score_no_high_weight_signal() -> None:
    # Score ≥ 50 but no signal with weight ≥ 20 → inconclusive (rule 5 fallback)
    # Build score >= 50 using only signals with weight < 20
    signals = [make_signal(10, signal_id=f"s{i}") for i in range(6)]  # score = 60
    result = score(signals)
    assert result.risk_score == 60
    assert not any(s.weight >= 20 for s in signals)
    assert result.verdict == "inconclusive"


# ── Return type ───────────────────────────────────────────────────────────────


def test_score_returns_score_result_instance() -> None:
    result = score([make_signal(10)])
    assert isinstance(result, ScoreResult)


def test_score_result_is_frozen() -> None:
    result = score([make_signal(10)])
    with pytest.raises((AttributeError, TypeError)):
        result.risk_score = 99  # type: ignore[misc]
