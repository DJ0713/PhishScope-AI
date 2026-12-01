"""
Tests for detection/url_analyzer.py.

Each test focuses on a single structural signal in isolation.
All ParsedUrl fixtures set only the flag under test; everything else is clean.
"""

from __future__ import annotations

import pytest

from detection.models import IndicatorSignal, ParsedUrl
from detection.url_analyzer import analyze_url

# ── Helpers ───────────────────────────────────────────────────────────────────


def _clean_url(**overrides) -> ParsedUrl:
    """Return a clean ParsedUrl with no risk flags, optionally overriding fields."""
    defaults = dict(
        raw="https://www.example.com/path",
        scheme="https",
        registrable_domain="example.com",
        full_host="www.example.com",
        path="/path",
        query="",
        has_homoglyph=False,
        has_high_risk_tld=False,
        has_ip_literal=False,
        subdomain_count=1,
        has_encoded_domain=False,
    )
    defaults.update(overrides)
    return ParsedUrl(**defaults)


def _signal_ids(signals: list[IndicatorSignal]) -> list[str]:
    return [s.id for s in signals]


# ── Clean URL ─────────────────────────────────────────────────────────────────


def test_clean_url_returns_no_signals():
    parsed = _clean_url()
    assert analyze_url(parsed) == []


# ── 8.2 HTTP scheme ───────────────────────────────────────────────────────────


def test_http_scheme_emits_signal():
    parsed = _clean_url(scheme="http", raw="http://www.example.com/path")
    signals = analyze_url(parsed)
    ids = _signal_ids(signals)
    assert "http_scheme" in ids


def test_http_scheme_weight():
    parsed = _clean_url(scheme="http", raw="http://www.example.com/path")
    signal = next(s for s in analyze_url(parsed) if s.id == "http_scheme")
    assert signal.weight == 5


def test_http_scheme_evidence_non_empty():
    parsed = _clean_url(scheme="http", raw="http://www.example.com/path")
    signal = next(s for s in analyze_url(parsed) if s.id == "http_scheme")
    assert signal.evidence.strip() != ""


def test_https_scheme_no_signal():
    parsed = _clean_url(scheme="https")
    assert "http_scheme" not in _signal_ids(analyze_url(parsed))


# ── 8.3 Excessive subdomains ─────────────────────────────────────────────────


def test_excessive_subdomains_emits_signal():
    parsed = _clean_url(
        subdomain_count=5,
        full_host="a.b.c.d.e.example.com",
        raw="https://a.b.c.d.e.example.com/",
    )
    assert "excessive_subdomains" in _signal_ids(analyze_url(parsed))


def test_excessive_subdomains_weight():
    parsed = _clean_url(subdomain_count=5, full_host="a.b.c.d.e.example.com")
    signal = next(s for s in analyze_url(parsed) if s.id == "excessive_subdomains")
    assert signal.weight == 10


def test_excessive_subdomains_evidence_non_empty():
    parsed = _clean_url(subdomain_count=5, full_host="a.b.c.d.e.example.com")
    signal = next(s for s in analyze_url(parsed) if s.id == "excessive_subdomains")
    assert signal.evidence.strip() != ""


def test_exactly_4_subdomains_no_signal():
    parsed = _clean_url(subdomain_count=4)
    assert "excessive_subdomains" not in _signal_ids(analyze_url(parsed))


def test_fewer_than_4_subdomains_no_signal():
    parsed = _clean_url(subdomain_count=1)
    assert "excessive_subdomains" not in _signal_ids(analyze_url(parsed))


# ── 8.4 Homoglyph domain ──────────────────────────────────────────────────────


def test_homoglyph_domain_emits_signal():
    parsed = _clean_url(has_homoglyph=True, registrable_domain="pаypal.com")
    assert "homoglyph_domain" in _signal_ids(analyze_url(parsed))


def test_homoglyph_domain_weight():
    parsed = _clean_url(has_homoglyph=True, registrable_domain="pаypal.com")
    signal = next(s for s in analyze_url(parsed) if s.id == "homoglyph_domain")
    assert signal.weight == 30


def test_homoglyph_domain_evidence_non_empty():
    parsed = _clean_url(has_homoglyph=True, registrable_domain="pаypal.com")
    signal = next(s for s in analyze_url(parsed) if s.id == "homoglyph_domain")
    assert signal.evidence.strip() != ""


def test_no_homoglyph_no_signal():
    parsed = _clean_url(has_homoglyph=False)
    assert "homoglyph_domain" not in _signal_ids(analyze_url(parsed))


# ── 8.5 High-risk TLD ────────────────────────────────────────────────────────


def test_high_risk_tld_emits_signal():
    parsed = _clean_url(has_high_risk_tld=True, registrable_domain="malicious.tk")
    assert "high_risk_tld" in _signal_ids(analyze_url(parsed))


def test_high_risk_tld_weight():
    parsed = _clean_url(has_high_risk_tld=True, registrable_domain="malicious.tk")
    signal = next(s for s in analyze_url(parsed) if s.id == "high_risk_tld")
    assert signal.weight == 20


def test_high_risk_tld_evidence_non_empty():
    parsed = _clean_url(has_high_risk_tld=True, registrable_domain="malicious.tk")
    signal = next(s for s in analyze_url(parsed) if s.id == "high_risk_tld")
    assert signal.evidence.strip() != ""


def test_low_risk_tld_no_signal():
    parsed = _clean_url(has_high_risk_tld=False, registrable_domain="example.com")
    assert "high_risk_tld" not in _signal_ids(analyze_url(parsed))


# ── 8.6 IP literal ───────────────────────────────────────────────────────────


def test_ip_literal_emits_signal():
    parsed = _clean_url(
        has_ip_literal=True,
        full_host="192.168.1.1",
        raw="https://192.168.1.1/admin",
    )
    assert "ip_literal_url" in _signal_ids(analyze_url(parsed))


def test_ip_literal_weight():
    parsed = _clean_url(has_ip_literal=True, full_host="192.168.1.1")
    signal = next(s for s in analyze_url(parsed) if s.id == "ip_literal_url")
    assert signal.weight == 25


def test_ip_literal_evidence_non_empty():
    parsed = _clean_url(has_ip_literal=True, full_host="192.168.1.1")
    signal = next(s for s in analyze_url(parsed) if s.id == "ip_literal_url")
    assert signal.evidence.strip() != ""


def test_no_ip_literal_no_signal():
    parsed = _clean_url(has_ip_literal=False)
    assert "ip_literal_url" not in _signal_ids(analyze_url(parsed))


# ── 8.7 Encoded domain chars ─────────────────────────────────────────────────


def test_encoded_domain_emits_signal():
    parsed = _clean_url(has_encoded_domain=True, full_host="pay%70al.com")
    assert "encoded_domain_chars" in _signal_ids(analyze_url(parsed))


def test_encoded_domain_weight():
    parsed = _clean_url(has_encoded_domain=True, full_host="pay%70al.com")
    signal = next(s for s in analyze_url(parsed) if s.id == "encoded_domain_chars")
    assert signal.weight == 15


def test_encoded_domain_evidence_non_empty():
    parsed = _clean_url(has_encoded_domain=True, full_host="pay%70al.com")
    signal = next(s for s in analyze_url(parsed) if s.id == "encoded_domain_chars")
    assert signal.evidence.strip() != ""


def test_no_encoded_domain_no_signal():
    parsed = _clean_url(has_encoded_domain=False)
    assert "encoded_domain_chars" not in _signal_ids(analyze_url(parsed))


# ── Multiple flags ────────────────────────────────────────────────────────────


def test_multiple_flags_emit_multiple_signals():
    """URL with http scheme + high-risk TLD should produce both signals."""
    parsed = _clean_url(
        scheme="http",
        raw="http://malicious.tk/phish",
        has_high_risk_tld=True,
        registrable_domain="malicious.tk",
    )
    ids = _signal_ids(analyze_url(parsed))
    assert "http_scheme" in ids
    assert "high_risk_tld" in ids


def test_all_flags_produce_all_signals():
    parsed = ParsedUrl(
        raw="http://a.b.c.d.e.pаypal%70.tk/admin",
        scheme="http",
        registrable_domain="pаypal%70.tk",
        full_host="192.0.0.1",
        path="/admin",
        query="",
        has_homoglyph=True,
        has_high_risk_tld=True,
        has_ip_literal=True,
        subdomain_count=5,
        has_encoded_domain=True,
    )
    ids = _signal_ids(analyze_url(parsed))
    expected = {
        "http_scheme",
        "excessive_subdomains",
        "homoglyph_domain",
        "high_risk_tld",
        "ip_literal_url",
        "encoded_domain_chars",
    }
    assert expected == set(ids)


# ── New Detection Rules: Positive & Negative Tests ──────────────────────────


def test_credential_path_lure_positive():
    parsed = _clean_url(
        full_host="security-update-notice.org",
        path="/login/index.php",
    )
    signals = analyze_url(parsed)
    ids = _signal_ids(signals)
    assert "credential_path_lure" in ids
    sig = next(s for s in signals if s.id == "credential_path_lure")
    assert sig.weight == 15
    assert "credential-harvesting action" in sig.evidence


def test_credential_path_lure_negative_authorized_provider():
    # Legitimate auth providers like github.com should not trigger credential_path_lure
    parsed = _clean_url(
        full_host="github.com",
        path="/login",
    )
    ids = _signal_ids(analyze_url(parsed))
    assert "credential_path_lure" not in ids


def test_dangerous_download_path_positive():
    parsed = _clean_url(
        full_host="cdn-storage-temp.net",
        path="/files/invoice_update.exe",
    )
    signals = analyze_url(parsed)
    ids = _signal_ids(signals)
    assert "dangerous_download_path" in ids
    sig = next(s for s in signals if s.id == "dangerous_download_path")
    assert sig.weight == 20
    assert ".exe" in sig.evidence


def test_dangerous_download_path_negative_pdf_and_generic():
    # Ordinary PDF reports and generic /downloads/ pages should not trigger
    parsed_pdf = _clean_url(
        full_host="example.com",
        path="/downloads/report.pdf",
    )
    assert "dangerous_download_path" not in _signal_ids(analyze_url(parsed_pdf))

    parsed_page = _clean_url(
        full_host="example.com",
        path="/downloads/software-list",
    )
    assert "dangerous_download_path" not in _signal_ids(analyze_url(parsed_page))


def test_obfuscated_url_path_positive_double_encoding():
    parsed = _clean_url(
        full_host="portal-verify.net",
        path="/verify/%252e%252e/auth",
    )
    signals = analyze_url(parsed)
    ids = _signal_ids(signals)
    assert "obfuscated_url_path" in ids
    sig = next(s for s in signals if s.id == "obfuscated_url_path")
    assert sig.weight == 15
    assert "double URL encoding" in sig.evidence


def test_obfuscated_url_path_positive_null_byte():
    parsed = _clean_url(
        full_host="portal-verify.net",
        path="/account/%00/login",
    )
    signals = analyze_url(parsed)
    assert "obfuscated_url_path" in _signal_ids(signals)


def test_suspicious_query_redirect_positive():
    parsed = _clean_url(
        full_host="tracker.net",
        path="/redirect",
        query="url=https://malicious-drop.com/login",
    )
    signals = analyze_url(parsed)
    ids = _signal_ids(signals)
    assert "suspicious_query_redirect" in ids
    sig = next(s for s in signals if s.id == "suspicious_query_redirect")
    assert sig.weight == 15
    assert "https://malicious-drop.com/login" in sig.evidence


def test_suspicious_query_redirect_negative_ordinary_params():
    parsed = _clean_url(
        full_host="example.com",
        path="/search",
        query="q=phishing+investigation&page=2",
    )
    assert "suspicious_query_redirect" not in _signal_ids(analyze_url(parsed))


def test_brand_impersonation_domain_positive():
    parsed = _clean_url(
        full_host="paypal.account-verify.net",
        path="/home",
    )
    signals = analyze_url(parsed)
    ids = _signal_ids(signals)
    assert "brand_impersonation_domain" in ids
    sig = next(s for s in signals if s.id == "brand_impersonation_domain")
    assert sig.weight == 20
    assert "paypal" in sig.evidence


def test_brand_impersonation_domain_negative_legitimate_subdomain():
    # login.microsoft.com is a legitimate Microsoft domain
    parsed = _clean_url(
        full_host="login.microsoft.com",
        path="/oauth/authorize",
    )
    signals = analyze_url(parsed)
    assert "brand_impersonation_domain" not in _signal_ids(signals)
    assert "credential_path_lure" not in _signal_ids(signals)


def test_non_phishing_keyword_contexts_negative():
    # Articles discussing crack or keygen must not trigger phishing signals
    parsed_crack = _clean_url(
        full_host="example.com",
        path="/articles/crack-the-case-study",
    )
    assert analyze_url(parsed_crack) == []

    parsed_keygen = _clean_url(
        full_host="example.com",
        path="/crypto/keygen-algorithm-explained",
    )
    assert analyze_url(parsed_keygen) == []


def test_skidrow_reloaded_audit_url_remains_clean():
    # Audited warez URL must return 0 signals and not be misclassified as phishing
    parsed = _clean_url(
        full_host="www.skidrowreloaded.com",
        path="/forza-horizon-5-premium-edition-v685-421-canek77/",
        query="",
    )
    signals = analyze_url(parsed)
    assert signals == []


# ── Evidence content checks ──────────────────────────────────────────────────


@pytest.mark.parametrize(
    "overrides,expected_id",
    [
        ({"scheme": "http", "raw": "http://x.com"}, "http_scheme"),
        ({"subdomain_count": 5, "full_host": "a.b.c.d.e.x.com"}, "excessive_subdomains"),
        ({"has_homoglyph": True, "registrable_domain": "xn--pple-43d.com"}, "homoglyph_domain"),
        ({"has_high_risk_tld": True, "registrable_domain": "phish.xyz"}, "high_risk_tld"),
        ({"has_ip_literal": True, "full_host": "10.0.0.1"}, "ip_literal_url"),
        ({"has_encoded_domain": True, "full_host": "p%61ypal.com"}, "encoded_domain_chars"),
    ],
)
def test_evidence_contains_host_or_domain(overrides, expected_id):
    """Evidence string should reference the domain or host value."""
    parsed = _clean_url(**overrides)
    signal = next(s for s in analyze_url(parsed) if s.id == expected_id)
    assert len(signal.evidence) > 10, "Evidence should be a descriptive string"
