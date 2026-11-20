"""
Tests for detection/header_analyzer.py.

All tests use synthetic ExtractedEmail instances constructed inline — no .eml
fixtures are needed. Each test verifies that a specific signal fires (or does
not fire) on a precisely crafted input.
"""

from __future__ import annotations

import pytest

from detection.header_analyzer import analyze_headers
from detection.models import ExtractedEmail, IndicatorSignal

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_email(
    *,
    sender: str = "sender@example.com",
    reply_to: str | None = None,
    subject: str = "Hello",
    spf_header: str | None = "pass",
    dkim_header: str | None = "pass",
    dmarc_header: str | None = "pass",
    headers: dict[str, str] | None = None,
) -> ExtractedEmail:
    """Return a minimal but valid ExtractedEmail with caller-controlled fields."""
    return ExtractedEmail(
        sender=sender,
        reply_to=reply_to,
        recipients=["recipient@example.com"],
        subject=subject,
        date="Mon, 01 Jan 2024 12:00:00 +0000",
        message_id="<test@example.com>",
        headers=headers or {},
        body_text="This is a plain-text email body.",
        body_html=None,
        urls=[],
        domains=["example.com"],
        ip_addresses=[],
        email_addresses=["sender@example.com"],
        spf_header=spf_header,
        dkim_header=dkim_header,
        dmarc_header=dmarc_header,
    )


def _signal_ids(signals: list[IndicatorSignal]) -> list[str]:
    return [s.id for s in signals]


# ---------------------------------------------------------------------------
# 6.2  Reply-To mismatch
# ---------------------------------------------------------------------------


class TestReplyToMismatch:
    def test_fires_when_domains_differ(self) -> None:
        email = _make_email(
            sender="support@legitimate-bank.com",
            reply_to="attacker@evil-domain.xyz",
        )
        signals = analyze_headers(email)
        assert "reply_to_mismatch" in _signal_ids(signals)

    def test_weight_is_20(self) -> None:
        email = _make_email(
            sender="support@legitimate-bank.com",
            reply_to="attacker@evil-domain.xyz",
        )
        signals = analyze_headers(email)
        signal = next(s for s in signals if s.id == "reply_to_mismatch")
        assert signal.weight == 20

    def test_evidence_contains_both_domains(self) -> None:
        email = _make_email(
            sender="support@legitimate-bank.com",
            reply_to="attacker@evil-domain.xyz",
        )
        signals = analyze_headers(email)
        signal = next(s for s in signals if s.id == "reply_to_mismatch")
        assert "legitimate-bank.com" in signal.evidence
        assert "evil-domain.xyz" in signal.evidence

    def test_does_not_fire_when_reply_to_absent(self) -> None:
        email = _make_email(reply_to=None)
        signals = analyze_headers(email)
        assert "reply_to_mismatch" not in _signal_ids(signals)

    def test_does_not_fire_when_domains_match(self) -> None:
        email = _make_email(
            sender="support@example.com",
            reply_to="noreply@example.com",
        )
        signals = analyze_headers(email)
        assert "reply_to_mismatch" not in _signal_ids(signals)


# ---------------------------------------------------------------------------
# 6.3  From display name brand impersonation
# ---------------------------------------------------------------------------


class TestFromDisplayNameImpersonation:
    @pytest.mark.parametrize(
        "display_name,sending_domain",
        [
            ("PayPal Security", "paypa1.com"),
            ("Apple Support", "attacker.xyz"),
            ("Microsoft Account Team", "malicious-site.net"),
            ("Google Alert", "g00gle.tk"),
            ("Amazon Order", "amaz0n-seller.com"),
            ("Chase Bank", "phish.cc"),
            ("Wells Fargo Alert", "wellsfarg0.net"),
            ("Netflix Billing", "netflix-suspend.xyz"),
        ],
    )
    def test_fires_for_known_brand_in_display_name(
        self, display_name: str, sending_domain: str
    ) -> None:
        sender = f"{display_name} <noreply@{sending_domain}>"
        email = _make_email(sender=sender)
        signals = analyze_headers(email)
        assert "from_display_name_impersonation" in _signal_ids(signals)

    def test_weight_is_25(self) -> None:
        email = _make_email(sender="PayPal Security <noreply@paypa1.com>")
        signals = analyze_headers(email)
        signal = next(s for s in signals if s.id == "from_display_name_impersonation")
        assert signal.weight == 25

    def test_evidence_contains_brand_and_domain(self) -> None:
        email = _make_email(sender="Apple Support <alert@malicious.xyz>")
        signals = analyze_headers(email)
        signal = next(s for s in signals if s.id == "from_display_name_impersonation")
        assert "apple" in signal.evidence.lower()
        assert "malicious.xyz" in signal.evidence

    def test_does_not_fire_when_display_name_matches_domain(self) -> None:
        # Legitimate PayPal email: display name contains "paypal", domain also contains "paypal"
        email = _make_email(sender="PayPal <service@paypal.com>")
        signals = analyze_headers(email)
        assert "from_display_name_impersonation" not in _signal_ids(signals)

    def test_does_not_fire_for_unknown_brand(self) -> None:
        email = _make_email(sender="Acme Corp <billing@acme-corp.com>")
        signals = analyze_headers(email)
        assert "from_display_name_impersonation" not in _signal_ids(signals)

    def test_does_not_fire_when_no_display_name(self) -> None:
        email = _make_email(sender="noreply@example.com")
        signals = analyze_headers(email)
        assert "from_display_name_impersonation" not in _signal_ids(signals)

    def test_only_one_signal_emitted_per_email(self) -> None:
        # Even if multiple keywords could match, only one signal is emitted.
        email = _make_email(sender="PayPal Apple Bank <phish@evil.com>")
        ids = _signal_ids(analyze_headers(email))
        assert ids.count("from_display_name_impersonation") == 1


# ---------------------------------------------------------------------------
# 6.4  Missing SPF / DKIM / DMARC
# ---------------------------------------------------------------------------


class TestMissingAuthHeaders:
    def test_missing_spf_fires(self) -> None:
        email = _make_email(spf_header=None)
        signals = analyze_headers(email)
        assert "missing_spf" in _signal_ids(signals)

    def test_missing_dkim_fires(self) -> None:
        email = _make_email(dkim_header=None)
        signals = analyze_headers(email)
        assert "missing_dkim" in _signal_ids(signals)

    def test_missing_dmarc_fires(self) -> None:
        email = _make_email(dmarc_header=None)
        signals = analyze_headers(email)
        assert "missing_dmarc" in _signal_ids(signals)

    def test_spf_weight_is_5(self) -> None:
        email = _make_email(spf_header=None)
        signal = next(s for s in analyze_headers(email) if s.id == "missing_spf")
        assert signal.weight == 5

    def test_dkim_weight_is_5(self) -> None:
        email = _make_email(dkim_header=None)
        signal = next(s for s in analyze_headers(email) if s.id == "missing_dkim")
        assert signal.weight == 5

    def test_dmarc_weight_is_5(self) -> None:
        email = _make_email(dmarc_header=None)
        signal = next(s for s in analyze_headers(email) if s.id == "missing_dmarc")
        assert signal.weight == 5

    def test_all_three_fire_when_all_absent(self) -> None:
        email = _make_email(spf_header=None, dkim_header=None, dmarc_header=None)
        ids = _signal_ids(analyze_headers(email))
        assert "missing_spf" in ids
        assert "missing_dkim" in ids
        assert "missing_dmarc" in ids

    def test_spf_does_not_fire_when_present(self) -> None:
        email = _make_email(spf_header="v=spf1 include:_spf.example.com ~all")
        signals = analyze_headers(email)
        assert "missing_spf" not in _signal_ids(signals)

    def test_dkim_does_not_fire_when_present(self) -> None:
        email = _make_email(dkim_header="v=1; a=rsa-sha256; d=example.com")
        signals = analyze_headers(email)
        assert "missing_dkim" not in _signal_ids(signals)

    def test_dmarc_does_not_fire_when_present(self) -> None:
        email = _make_email(dmarc_header="v=DMARC1; p=reject")
        signals = analyze_headers(email)
        assert "missing_dmarc" not in _signal_ids(signals)

    def test_evidence_is_non_empty_for_each_signal(self) -> None:
        email = _make_email(spf_header=None, dkim_header=None, dmarc_header=None)
        for signal in analyze_headers(email):
            assert signal.evidence, f"Signal '{signal.id}' has empty evidence"


# ---------------------------------------------------------------------------
# 6.5  Envelope-from / From domain mismatch
# ---------------------------------------------------------------------------


class TestEnvelopeFromMismatch:
    def test_fires_when_return_path_domain_differs(self) -> None:
        email = _make_email(
            sender="support@legitimate.com",
            headers={"Return-Path": "<bounce@different-domain.net>"},
        )
        signals = analyze_headers(email)
        assert "envelope_from_mismatch" in _signal_ids(signals)

    def test_fires_with_lowercase_header_key(self) -> None:
        email = _make_email(
            sender="support@legitimate.com",
            headers={"return-path": "<bounce@different-domain.net>"},
        )
        signals = analyze_headers(email)
        assert "envelope_from_mismatch" in _signal_ids(signals)

    def test_weight_is_15(self) -> None:
        email = _make_email(
            sender="support@legitimate.com",
            headers={"Return-Path": "<bounce@different-domain.net>"},
        )
        signal = next(s for s in analyze_headers(email) if s.id == "envelope_from_mismatch")
        assert signal.weight == 15

    def test_evidence_contains_both_domains(self) -> None:
        email = _make_email(
            sender="support@legitimate.com",
            headers={"Return-Path": "<bounce@evil.net>"},
        )
        signal = next(s for s in analyze_headers(email) if s.id == "envelope_from_mismatch")
        assert "legitimate.com" in signal.evidence
        assert "evil.net" in signal.evidence

    def test_does_not_fire_when_domains_match(self) -> None:
        email = _make_email(
            sender="support@example.com",
            headers={"Return-Path": "<bounce@example.com>"},
        )
        signals = analyze_headers(email)
        assert "envelope_from_mismatch" not in _signal_ids(signals)

    def test_does_not_fire_when_return_path_absent(self) -> None:
        email = _make_email(sender="support@example.com", headers={})
        signals = analyze_headers(email)
        assert "envelope_from_mismatch" not in _signal_ids(signals)

    def test_handles_bare_address_in_return_path(self) -> None:
        """Return-Path without angle brackets should still work."""
        email = _make_email(
            sender="support@legitimate.com",
            headers={"Return-Path": "bounce@different-domain.net"},
        )
        signals = analyze_headers(email)
        assert "envelope_from_mismatch" in _signal_ids(signals)


# ---------------------------------------------------------------------------
# Clean email: no signals should fire
# ---------------------------------------------------------------------------


class TestCleanEmail:
    def test_no_signals_on_fully_clean_email(self) -> None:
        """A well-formed email with all auth headers and consistent addresses
        must produce zero signals."""
        email = _make_email(
            sender="Acme Corp <billing@acme.com>",
            reply_to="billing@acme.com",
            spf_header="v=spf1 include:_spf.acme.com ~all",
            dkim_header="v=1; a=rsa-sha256; d=acme.com; s=selector",
            dmarc_header="v=DMARC1; p=reject; rua=mailto:dmarc@acme.com",
            headers={"Return-Path": "<bounce@acme.com>"},
        )
        signals = analyze_headers(email)
        assert signals == [], f"Expected no signals, got: {signals}"

    def test_all_signal_evidence_strings_are_non_empty(self) -> None:
        """Every signal must carry non-empty evidence regardless of combination."""
        email = _make_email(
            sender="PayPal <noreply@paypa1.com>",
            reply_to="attacker@evil.xyz",
            spf_header=None,
            dkim_header=None,
            dmarc_header=None,
            headers={"Return-Path": "<bounce@another-domain.org>"},
        )
        for signal in analyze_headers(email):
            assert signal.evidence.strip(), (
                f"Signal '{signal.id}' has empty or whitespace-only evidence"
            )
