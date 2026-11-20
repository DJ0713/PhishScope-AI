"""
Tests for detection/body_analyzer.py.

All tests use synthetic ExtractedEmail instances constructed inline — no .eml
fixtures are needed. Each test verifies that a specific signal fires (or does
not fire) on a precisely crafted input.
"""

from __future__ import annotations

import pytest

from detection.body_analyzer import analyze_body
from detection.models import ExtractedEmail, IndicatorSignal

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_email(
    *,
    body_text: str = "",
    body_html: str | None = None,
    urls: list[str] | None = None,
) -> ExtractedEmail:
    """Return a minimal but valid ExtractedEmail with caller-controlled fields."""
    return ExtractedEmail(
        sender="sender@example.com",
        reply_to=None,
        recipients=["recipient@example.com"],
        subject="Test Subject",
        date="Mon, 01 Jan 2024 12:00:00 +0000",
        message_id="<test@example.com>",
        headers={},
        body_text=body_text,
        body_html=body_html,
        urls=urls or [],
        domains=[],
        ip_addresses=[],
        email_addresses=[],
        spf_header="pass",
        dkim_header="pass",
        dmarc_header="pass",
    )


def _signal_ids(signals: list[IndicatorSignal]) -> list[str]:
    return [s.id for s in signals]


# ---------------------------------------------------------------------------
# 7.2  Urgency language signal
# ---------------------------------------------------------------------------


class TestUrgencyLanguageSignal:
    def test_fires_on_urgency_keyword(self) -> None:
        email = _make_email(body_text="Your account has been suspended. Act now!")
        signals = analyze_body(email)
        assert "urgency_language" in _signal_ids(signals)

    def test_signal_id_and_weight_are_correct_for_one_keyword(self) -> None:
        email = _make_email(body_text="This is urgent. Please respond.")
        signals = analyze_body(email)
        signal = next(s for s in signals if s.id == "urgency_language")
        assert signal.weight == 10

    def test_weight_scales_with_keyword_count(self) -> None:
        # Two distinct urgency keywords → weight 20
        email = _make_email(body_text="Your account is suspended. Act immediately.")
        signals = analyze_body(email)
        signal = next(s for s in signals if s.id == "urgency_language")
        assert signal.weight == 20

    def test_weight_capped_at_30(self) -> None:
        # Body with many urgency keywords should cap at 30
        body = (
            "URGENT: unusual activity detected. "
            "Your account has been suspended. "
            "Security alert: action required immediately. "
            "Limited time to verify. "
            "Warning: access restricted. "
            "Final notice: locked. "
        )
        email = _make_email(body_text=body)
        signals = analyze_body(email)
        signal = next(s for s in signals if s.id == "urgency_language")
        assert signal.weight <= 30

    def test_weight_never_exceeds_30_regardless_of_keywords(self) -> None:
        # Artificially large urgency-laden body
        body = " ".join(
            [
                "urgent immediately suspended unusual activity limited time",
                "action required security alert act now expires locked",
                "blocked compromised alert warning attention required",
                "response required final notice last chance 24 hours",
                "48 hours access restricted access suspended unauthorized",
            ]
        )
        email = _make_email(body_text=body)
        signals = analyze_body(email)
        urgency = [s for s in signals if s.id == "urgency_language"]
        assert len(urgency) == 1
        assert urgency[0].weight <= 30

    def test_evidence_lists_matched_keywords(self) -> None:
        email = _make_email(body_text="Your account is suspended. Act immediately.")
        signals = analyze_body(email)
        signal = next(s for s in signals if s.id == "urgency_language")
        assert "suspended" in signal.evidence or "immediately" in signal.evidence

    def test_case_insensitive_matching(self) -> None:
        email = _make_email(body_text="URGENT: Your account is at risk.")
        signals = analyze_body(email)
        assert "urgency_language" in _signal_ids(signals)

    def test_does_not_fire_on_empty_body(self) -> None:
        email = _make_email(body_text="")
        signals = analyze_body(email)
        assert "urgency_language" not in _signal_ids(signals)

    def test_does_not_fire_on_plain_business_text(self) -> None:
        email = _make_email(
            body_text=(
                "Please find attached the quarterly report. "
                "Let me know if you have any questions. "
                "Best regards, Alice."
            )
        )
        signals = analyze_body(email)
        assert "urgency_language" not in _signal_ids(signals)

    def test_matches_in_html_body(self) -> None:
        email = _make_email(
            body_text="",
            body_html="<p>Your account has been <b>suspended</b>. Act now!</p>",
        )
        signals = analyze_body(email)
        assert "urgency_language" in _signal_ids(signals)


# ---------------------------------------------------------------------------
# 7.3  Credential/payment request signal
# ---------------------------------------------------------------------------


class TestCredentialRequestSignal:
    def test_fires_on_credential_keyword(self) -> None:
        email = _make_email(body_text="Please verify your account details immediately.")
        signals = analyze_body(email)
        assert "credential_request_body" in _signal_ids(signals)

    def test_weight_is_20(self) -> None:
        email = _make_email(body_text="Enter your password to continue.")
        signals = analyze_body(email)
        signal = next(s for s in signals if s.id == "credential_request_body")
        assert signal.weight == 20

    def test_fires_on_payment_keyword(self) -> None:
        email = _make_email(body_text="Please update your credit card information.")
        signals = analyze_body(email)
        assert "credential_request_body" in _signal_ids(signals)

    def test_fires_on_login_keyword(self) -> None:
        email = _make_email(body_text="Click here to login to your account.")
        signals = analyze_body(email)
        assert "credential_request_body" in _signal_ids(signals)

    def test_evidence_lists_matched_keywords(self) -> None:
        email = _make_email(body_text="Please verify your password now.")
        signals = analyze_body(email)
        signal = next(s for s in signals if s.id == "credential_request_body")
        assert "verify" in signal.evidence or "password" in signal.evidence

    def test_case_insensitive_matching(self) -> None:
        email = _make_email(body_text="VERIFY your identity by clicking the LINK.")
        signals = analyze_body(email)
        assert "credential_request_body" in _signal_ids(signals)

    def test_does_not_fire_on_empty_body(self) -> None:
        email = _make_email(body_text="")
        signals = analyze_body(email)
        assert "credential_request_body" not in _signal_ids(signals)

    def test_does_not_fire_on_plain_business_text(self) -> None:
        email = _make_email(
            body_text=(
                "Please find attached the quarterly report. "
                "Let me know if you have any questions. "
                "Best regards, Alice."
            )
        )
        signals = analyze_body(email)
        assert "credential_request_body" not in _signal_ids(signals)

    def test_fires_on_click_here_keyword(self) -> None:
        email = _make_email(body_text="Click here to reset your access.")
        signals = analyze_body(email)
        assert "credential_request_body" in _signal_ids(signals)


# ---------------------------------------------------------------------------
# 7.4  Excessive URL domains signal
# ---------------------------------------------------------------------------


class TestExcessiveUrlDomainsSignal:
    def test_fires_when_more_than_3_distinct_domains(self) -> None:
        email = _make_email(
            urls=[
                "https://domain1.com/page",
                "https://domain2.net/page",
                "https://domain3.org/page",
                "https://domain4.xyz/page",
            ]
        )
        signals = analyze_body(email)
        assert "excessive_url_domains" in _signal_ids(signals)

    def test_weight_is_15(self) -> None:
        email = _make_email(
            urls=[
                "https://alpha.com/a",
                "https://beta.com/b",
                "https://gamma.com/c",
                "https://delta.com/d",
            ]
        )
        signals = analyze_body(email)
        signal = next(s for s in signals if s.id == "excessive_url_domains")
        assert signal.weight == 15

    def test_evidence_lists_domains(self) -> None:
        email = _make_email(
            urls=[
                "https://alpha.com/a",
                "https://beta.com/b",
                "https://gamma.com/c",
                "https://delta.com/d",
            ]
        )
        signals = analyze_body(email)
        signal = next(s for s in signals if s.id == "excessive_url_domains")
        for domain in ("alpha.com", "beta.com", "gamma.com", "delta.com"):
            assert domain in signal.evidence

    def test_does_not_fire_with_exactly_3_domains(self) -> None:
        email = _make_email(
            urls=[
                "https://domain1.com/page",
                "https://domain2.net/page",
                "https://domain3.org/page",
            ]
        )
        signals = analyze_body(email)
        assert "excessive_url_domains" not in _signal_ids(signals)

    def test_does_not_fire_with_fewer_than_3_domains(self) -> None:
        email = _make_email(
            urls=[
                "https://domain1.com/page1",
                "https://domain1.com/page2",
                "https://domain2.net/page",
            ]
        )
        signals = analyze_body(email)
        assert "excessive_url_domains" not in _signal_ids(signals)

    def test_multiple_urls_same_domain_count_as_one(self) -> None:
        # 5 URLs but only 2 distinct domains → should not fire
        email = _make_email(
            urls=[
                "https://example.com/a",
                "https://example.com/b",
                "https://example.com/c",
                "https://other.com/d",
                "https://other.com/e",
            ]
        )
        signals = analyze_body(email)
        assert "excessive_url_domains" not in _signal_ids(signals)

    def test_does_not_fire_with_no_urls(self) -> None:
        email = _make_email(urls=[])
        signals = analyze_body(email)
        assert "excessive_url_domains" not in _signal_ids(signals)

    def test_fires_with_exactly_4_distinct_domains(self) -> None:
        email = _make_email(
            urls=[
                "http://a.com/1",
                "http://b.com/2",
                "http://c.com/3",
                "http://d.com/4",
            ]
        )
        signals = analyze_body(email)
        assert "excessive_url_domains" in _signal_ids(signals)


# ---------------------------------------------------------------------------
# No false positives on plain business email
# ---------------------------------------------------------------------------


class TestNoFalsePositivesOnCleanEmail:
    def test_plain_business_email_returns_no_signals(self) -> None:
        email = _make_email(
            body_text=(
                "Hi Bob,\n\n"
                "Please find attached the quarterly report for Q3 2024. "
                "The numbers look positive overall. "
                "Let me know if you have any questions or need clarification "
                "on any of the figures.\n\n"
                "Best regards,\nAlice"
            ),
            urls=["https://company-intranet.example.com/reports/q3-2024.pdf"],
        )
        signals = analyze_body(email)
        assert signals == [], f"Expected no signals on clean email, got: {signals}"

    def test_empty_email_returns_no_signals(self) -> None:
        email = _make_email(body_text="", urls=[])
        signals = analyze_body(email)
        assert signals == []

    def test_meeting_invite_email_returns_no_signals(self) -> None:
        email = _make_email(
            body_text=(
                "Hi team,\n\n"
                "I'd like to schedule a meeting to discuss the project timeline. "
                "Please respond with your availability for next week.\n\n"
                "Thanks,\nCharlie"
            )
        )
        signals = analyze_body(email)
        assert signals == [], f"Expected no signals on meeting invite, got: {signals}"


# ---------------------------------------------------------------------------
# Signal property: evidence is always non-empty
# ---------------------------------------------------------------------------


class TestSignalEvidence:
    @pytest.mark.parametrize(
        "body_text",
        [
            "URGENT: Your account is suspended. Action required immediately.",
            "Please verify your password and login credentials now.",
        ],
    )
    def test_all_signals_have_non_empty_evidence(self, body_text: str) -> None:
        email = _make_email(body_text=body_text)
        for signal in analyze_body(email):
            assert signal.evidence.strip(), (
                f"Signal '{signal.id}' has empty or whitespace-only evidence"
            )

    def test_excessive_domains_signal_evidence_is_non_empty(self) -> None:
        email = _make_email(
            urls=[
                "https://a.com/x",
                "https://b.com/x",
                "https://c.com/x",
                "https://d.com/x",
            ]
        )
        for signal in analyze_body(email):
            assert signal.evidence.strip(), (
                f"Signal '{signal.id}' has empty or whitespace-only evidence"
            )
