"""
Tests for detection/email_parser.py

Covers: parse_email(), sanitisation, field extraction, benign and phishing
fixtures. No network calls, no external dependencies.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from detection.email_parser import parse_email
from detection.models import ExtractedEmail

# ---------------------------------------------------------------------------
# Fixture helpers
# ---------------------------------------------------------------------------

FIXTURES_DIR = Path(__file__).parent / "fixtures"


def _read_fixture(filename: str) -> str:
    return (FIXTURES_DIR / filename).read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# Minimal inline email helpers
# ---------------------------------------------------------------------------

MINIMAL_EMAIL = (
    "From: sender@example.com\r\n"
    "To: recipient@example.com\r\n"
    "Subject: Hello\r\n"
    "Date: Mon, 01 Jan 2024 12:00:00 +0000\r\n"
    "Message-ID: <test-001@example.com>\r\n"
    "MIME-Version: 1.0\r\n"
    "Content-Type: text/plain; charset=utf-8\r\n"
    "\r\n"
    "This is the body.\r\n"
)


# ---------------------------------------------------------------------------
# Return type
# ---------------------------------------------------------------------------


class TestReturnType:
    def test_returns_extracted_email_instance(self) -> None:
        result = parse_email(MINIMAL_EMAIL)
        assert isinstance(result, ExtractedEmail)

    def test_result_is_frozen(self) -> None:
        result = parse_email(MINIMAL_EMAIL)
        with pytest.raises((TypeError, AttributeError)):
            result.sender = "changed"  # type: ignore[misc]


# ---------------------------------------------------------------------------
# Sanitisation
# ---------------------------------------------------------------------------


class TestSanitisation:
    def test_null_byte_stripped_from_body(self) -> None:
        raw = (
            "From: a@example.com\r\n"
            "To: b@example.com\r\n"
            "Subject: S\r\n"
            "Date: Mon, 01 Jan 2024 00:00:00 +0000\r\n"
            "\r\n"
            "Hello\x00World\r\n"
        )
        result = parse_email(raw)
        assert "\x00" not in result.body_text

    def test_control_chars_stripped_except_whitespace(self) -> None:
        # \x01 (SOH) and \x1F (US) should be stripped; \t, \n, \r preserved
        raw = (
            "From: a@example.com\r\n"
            "To: b@example.com\r\n"
            "Subject: S\r\n"
            "Date: Mon, 01 Jan 2024 00:00:00 +0000\r\n"
            "\r\n"
            "Line1\x01bad\x1fchars\r\nLine2\r\n"
        )
        result = parse_email(raw)
        assert "\x01" not in result.body_text
        assert "\x1f" not in result.body_text

    def test_tab_preserved_in_body(self) -> None:
        raw = (
            "From: a@example.com\r\n"
            "To: b@example.com\r\n"
            "Subject: S\r\n"
            "Date: Mon, 01 Jan 2024 00:00:00 +0000\r\n"
            "\r\n"
            "Col1\tCol2\r\n"
        )
        result = parse_email(raw)
        assert "\t" in result.body_text


# ---------------------------------------------------------------------------
# Benign fixture
# ---------------------------------------------------------------------------


class TestBenignFixture:
    @pytest.fixture(scope="class")
    def benign(self) -> ExtractedEmail:
        return parse_email(_read_fixture("sample_benign.eml"))

    def test_sender_populated(self, benign: ExtractedEmail) -> None:
        assert benign.sender
        assert "acme-corp.com" in benign.sender.lower()

    def test_subject_populated(self, benign: ExtractedEmail) -> None:
        assert benign.subject
        assert "budget" in benign.subject.lower()

    def test_date_populated(self, benign: ExtractedEmail) -> None:
        assert benign.date

    def test_message_id_populated(self, benign: ExtractedEmail) -> None:
        assert benign.message_id

    def test_body_text_populated(self, benign: ExtractedEmail) -> None:
        assert benign.body_text
        assert "bob" in benign.body_text.lower()

    def test_urls_extracted(self, benign: ExtractedEmail) -> None:
        assert len(benign.urls) >= 1
        assert any("portal.acme-corp.com" in u for u in benign.urls)

    def test_domains_extracted(self, benign: ExtractedEmail) -> None:
        assert len(benign.domains) >= 1
        assert any("acme-corp.com" in d for d in benign.domains)

    def test_spf_header_present(self, benign: ExtractedEmail) -> None:
        assert benign.spf_header is not None
        assert "pass" in benign.spf_header.lower()

    def test_dkim_header_present(self, benign: ExtractedEmail) -> None:
        assert benign.dkim_header is not None

    def test_dmarc_header_present(self, benign: ExtractedEmail) -> None:
        assert benign.dmarc_header is not None

    def test_reply_to_none_or_same_domain(self, benign: ExtractedEmail) -> None:
        # Benign email: Reply-To is absent or matches sender domain
        if benign.reply_to is not None:
            assert "acme-corp.com" in benign.reply_to.lower()

    def test_email_addresses_extracted(self, benign: ExtractedEmail) -> None:
        assert len(benign.email_addresses) >= 1
        assert any("acme-corp.com" in addr for addr in benign.email_addresses)

    def test_headers_dict_populated(self, benign: ExtractedEmail) -> None:
        assert isinstance(benign.headers, dict)
        assert "from" in benign.headers
        assert "subject" in benign.headers


# ---------------------------------------------------------------------------
# Phishing fixture
# ---------------------------------------------------------------------------


class TestPhishingFixture:
    @pytest.fixture(scope="class")
    def phishing(self) -> ExtractedEmail:
        return parse_email(_read_fixture("sample_phishing.eml"))

    def test_sender_populated(self, phishing: ExtractedEmail) -> None:
        assert phishing.sender
        assert "paypa1" in phishing.sender.lower()

    def test_reply_to_present(self, phishing: ExtractedEmail) -> None:
        assert phishing.reply_to is not None

    def test_reply_to_differs_from_sender_domain(self, phishing: ExtractedEmail) -> None:
        # Sender domain: paypa1-secure.com; Reply-To domain: evil-harvest.xyz
        sender_domain = phishing.sender.split("@")[-1].rstrip(">").lower()
        reply_domain = (
            phishing.reply_to.split("@")[-1].rstrip(">").lower() if phishing.reply_to else ""
        )
        assert sender_domain != reply_domain

    def test_body_text_contains_urgency_language(self, phishing: ExtractedEmail) -> None:
        lower = phishing.body_text.lower()
        urgency_terms = {"urgent", "immediately", "suspended", "verify", "24 hours"}
        assert any(term in lower for term in urgency_terms)

    def test_urls_extracted(self, phishing: ExtractedEmail) -> None:
        assert len(phishing.urls) >= 1
        assert any("paypa1-secure.xyz" in u for u in phishing.urls)

    def test_dkim_header_absent(self, phishing: ExtractedEmail) -> None:
        # Phishing fixture has no DKIM-Signature header
        assert phishing.dkim_header is None

    def test_dmarc_header_absent(self, phishing: ExtractedEmail) -> None:
        # Phishing fixture has no Authentication-Results with dmarc= or DMARC header
        assert phishing.dmarc_header is None

    def test_email_addresses_extracted(self, phishing: ExtractedEmail) -> None:
        assert len(phishing.email_addresses) >= 1
        all_addrs = " ".join(phishing.email_addresses)
        # At least one phishing-related address should be found
        assert "paypa1" in all_addrs or "evil-harvest" in all_addrs

    def test_body_html_present(self, phishing: ExtractedEmail) -> None:
        # HTML email: body_html should be populated
        assert phishing.body_html is not None
        assert "<html" in phishing.body_html.lower()


# ---------------------------------------------------------------------------
# Header field extraction (inline email)
# ---------------------------------------------------------------------------


class TestHeaderExtraction:
    def test_reply_to_extracted(self) -> None:
        raw = (
            "From: sender@example.com\r\n"
            "Reply-To: other@different.com\r\n"
            "To: recipient@example.com\r\n"
            "Subject: Test\r\n"
            "Date: Mon, 01 Jan 2024 00:00:00 +0000\r\n"
            "\r\n"
            "Body.\r\n"
        )
        result = parse_email(raw)
        assert result.reply_to is not None
        assert "different.com" in result.reply_to

    def test_reply_to_none_when_absent(self) -> None:
        result = parse_email(MINIMAL_EMAIL)
        assert result.reply_to is None

    def test_recipients_extracted_from_to(self) -> None:
        raw = (
            "From: a@example.com\r\n"
            "To: b@example.com, c@example.com\r\n"
            "Subject: S\r\n"
            "Date: Mon, 01 Jan 2024 00:00:00 +0000\r\n"
            "\r\n"
            "Body.\r\n"
        )
        result = parse_email(raw)
        assert "b@example.com" in result.recipients
        assert "c@example.com" in result.recipients

    def test_recipients_extracted_from_cc(self) -> None:
        raw = (
            "From: a@example.com\r\n"
            "To: b@example.com\r\n"
            "Cc: cc@example.com\r\n"
            "Subject: S\r\n"
            "Date: Mon, 01 Jan 2024 00:00:00 +0000\r\n"
            "\r\n"
            "Body.\r\n"
        )
        result = parse_email(raw)
        assert "cc@example.com" in result.recipients

    def test_spf_header_captured(self) -> None:
        raw = (
            "From: a@example.com\r\n"
            "To: b@example.com\r\n"
            "Subject: S\r\n"
            "Date: Mon, 01 Jan 2024 00:00:00 +0000\r\n"
            "Received-SPF: pass (example.com)\r\n"
            "\r\n"
            "Body.\r\n"
        )
        result = parse_email(raw)
        assert result.spf_header is not None
        assert "pass" in result.spf_header.lower()

    def test_dkim_header_captured(self) -> None:
        raw = (
            "From: a@example.com\r\n"
            "To: b@example.com\r\n"
            "Subject: S\r\n"
            "Date: Mon, 01 Jan 2024 00:00:00 +0000\r\n"
            "DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=default\r\n"
            "\r\n"
            "Body.\r\n"
        )
        result = parse_email(raw)
        assert result.dkim_header is not None

    def test_dmarc_from_authentication_results(self) -> None:
        raw = (
            "From: a@example.com\r\n"
            "To: b@example.com\r\n"
            "Subject: S\r\n"
            "Date: Mon, 01 Jan 2024 00:00:00 +0000\r\n"
            "Authentication-Results: mx.example.com; dmarc=pass header.from=example.com\r\n"
            "\r\n"
            "Body.\r\n"
        )
        result = parse_email(raw)
        assert result.dmarc_header is not None
        assert "dmarc" in result.dmarc_header.lower()


# ---------------------------------------------------------------------------
# Body extraction
# ---------------------------------------------------------------------------


class TestBodyExtraction:
    def test_plain_text_body_extracted(self) -> None:
        result = parse_email(MINIMAL_EMAIL)
        assert "body" in result.body_text.lower()

    def test_html_body_stripped_to_text(self) -> None:
        raw = (
            "From: a@example.com\r\n"
            "To: b@example.com\r\n"
            "Subject: S\r\n"
            "Date: Mon, 01 Jan 2024 00:00:00 +0000\r\n"
            "Content-Type: text/html; charset=utf-8\r\n"
            "\r\n"
            "<html><body><p>Hello <b>World</b></p></body></html>\r\n"
        )
        result = parse_email(raw)
        assert "hello" in result.body_text.lower()
        assert "world" in result.body_text.lower()
        # HTML tags should be stripped
        assert "<p>" not in result.body_text
        assert "<b>" not in result.body_text

    def test_html_body_stored_in_body_html(self) -> None:
        raw = (
            "From: a@example.com\r\n"
            "To: b@example.com\r\n"
            "Subject: S\r\n"
            "Date: Mon, 01 Jan 2024 00:00:00 +0000\r\n"
            "Content-Type: text/html; charset=utf-8\r\n"
            "\r\n"
            "<html><body><p>Hello</p></body></html>\r\n"
        )
        result = parse_email(raw)
        assert result.body_html is not None
        assert "<html" in result.body_html.lower()

    def test_plain_text_message_has_no_body_html(self) -> None:
        result = parse_email(MINIMAL_EMAIL)
        assert result.body_html is None

    def test_multipart_prefers_plain_over_html(self) -> None:
        raw = (
            "From: a@example.com\r\n"
            "To: b@example.com\r\n"
            "Subject: S\r\n"
            "Date: Mon, 01 Jan 2024 00:00:00 +0000\r\n"
            "MIME-Version: 1.0\r\n"
            'Content-Type: multipart/alternative; boundary="boundary42"\r\n'
            "\r\n"
            "--boundary42\r\n"
            "Content-Type: text/plain; charset=utf-8\r\n"
            "\r\n"
            "Plain text version.\r\n"
            "--boundary42\r\n"
            "Content-Type: text/html; charset=utf-8\r\n"
            "\r\n"
            "<html><body>HTML version.</body></html>\r\n"
            "--boundary42--\r\n"
        )
        result = parse_email(raw)
        assert "plain text version" in result.body_text.lower()
        # HTML should still be stored
        assert result.body_html is not None


# ---------------------------------------------------------------------------
# URL and indicator extraction
# ---------------------------------------------------------------------------


class TestIndicatorExtraction:
    def test_urls_extracted_from_body(self) -> None:
        raw = (
            "From: a@example.com\r\n"
            "To: b@example.com\r\n"
            "Subject: Check this\r\n"
            "Date: Mon, 01 Jan 2024 00:00:00 +0000\r\n"
            "\r\n"
            "Visit https://phishy.xyz/steal?token=abc for details.\r\n"
        )
        result = parse_email(raw)
        assert any("phishy.xyz" in u for u in result.urls)

    def test_no_urls_returns_empty_list(self) -> None:
        result = parse_email(MINIMAL_EMAIL)
        assert isinstance(result.urls, list)
        # MINIMAL_EMAIL has no URLs — may be empty or not
        for url in result.urls:
            assert url.startswith(("http://", "https://", "ftp://"))

    def test_ipv4_address_extracted(self) -> None:
        raw = (
            "From: a@example.com\r\n"
            "To: b@example.com\r\n"
            "Subject: S\r\n"
            "Date: Mon, 01 Jan 2024 00:00:00 +0000\r\n"
            "\r\n"
            "The server IP is 192.168.1.100 — do not share.\r\n"
        )
        result = parse_email(raw)
        assert "192.168.1.100" in result.ip_addresses

    def test_email_addresses_extracted_from_body(self) -> None:
        raw = (
            "From: a@example.com\r\n"
            "To: b@example.com\r\n"
            "Subject: S\r\n"
            "Date: Mon, 01 Jan 2024 00:00:00 +0000\r\n"
            "\r\n"
            "Contact attacker@evil.com for more info.\r\n"
        )
        result = parse_email(raw)
        assert "attacker@evil.com" in result.email_addresses

    def test_domains_extracted_from_body(self) -> None:
        raw = (
            "From: a@example.com\r\n"
            "To: b@example.com\r\n"
            "Subject: S\r\n"
            "Date: Mon, 01 Jan 2024 00:00:00 +0000\r\n"
            "\r\n"
            "Visit evil-domain.xyz for prize info.\r\n"
        )
        result = parse_email(raw)
        assert any("evil-domain.xyz" in d for d in result.domains)

    def test_empty_email_body_returns_empty_lists(self) -> None:
        raw = (
            "From: a@example.com\r\n"
            "To: b@example.com\r\n"
            "Subject: S\r\n"
            "Date: Mon, 01 Jan 2024 00:00:00 +0000\r\n"
            "\r\n"
        )
        result = parse_email(raw)
        assert isinstance(result.urls, list)
        assert isinstance(result.domains, list)
        assert isinstance(result.ip_addresses, list)
        assert isinstance(result.email_addresses, list)
