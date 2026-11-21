"""
Tests for detection/url_extractor.py

All tests use inline fixtures — no network calls, no file I/O.
"""

from __future__ import annotations

from detection.url_extractor import (
    extract_urls,
    load_homoglyph_map,
    load_suspicious_tlds,
    parse_url,
)

# ---------------------------------------------------------------------------
# Shared test data
# ---------------------------------------------------------------------------

SAMPLE_TLD_LIST: frozenset[str] = frozenset({"xyz", "tk", "top", "click", "ml"})

# Maps Cyrillic and other lookalike characters to their ASCII equivalents
SAMPLE_HOMOGLYPH_MAP: dict[str, str] = {
    "а": "a",  # Cyrillic small а (U+0430)
    "е": "e",  # Cyrillic small е (U+0435)
    "о": "o",  # Cyrillic small о (U+043E)
    "р": "p",  # Cyrillic small р (U+0440)
    "с": "c",  # Cyrillic small с (U+0441)
    "х": "x",  # Cyrillic small х (U+0445)
}

EMPTY_TLD_LIST: frozenset[str] = frozenset()
EMPTY_HOMOGLYPH_MAP: dict[str, str] = {}


# ---------------------------------------------------------------------------
# extract_urls — extraction tests
# ---------------------------------------------------------------------------


class TestExtractUrls:
    def test_extracts_multiple_urls_from_body_text(self) -> None:
        text = (
            "Please visit https://example.com/page and also "
            "check http://test.org/path?q=1 for details."
        )
        urls = extract_urls(text)
        assert "https://example.com/page" in urls
        assert "http://test.org/path?q=1" in urls
        assert len(urls) == 2

    def test_extracts_url_from_header_style_text(self) -> None:
        text = "From: user@example.com\nX-Original-URL: https://evil.com/path\nSubject: Test"
        urls = extract_urls(text)
        assert urls == ["https://evil.com/path"]

    def test_deduplication_same_url_twice(self) -> None:
        text = "See https://example.com/page for info. Also https://example.com/page is relevant."
        urls = extract_urls(text)
        assert urls.count("https://example.com/page") == 1

    def test_preserves_first_occurrence_order(self) -> None:
        text = "First: https://first.com then https://second.com then https://first.com again"
        urls = extract_urls(text)
        assert urls == ["https://first.com", "https://second.com"]

    def test_empty_string_returns_empty_list(self) -> None:
        assert extract_urls("") == []

    def test_no_urls_returns_empty_list(self) -> None:
        assert extract_urls("No links here, just plain text.") == []

    def test_strips_trailing_punctuation(self) -> None:
        text = "Visit https://example.com/path."
        urls = extract_urls(text)
        assert "https://example.com/path" in urls
        # The trailing dot must not be part of the URL
        assert all(not u.endswith(".") for u in urls)

    def test_multiple_urls_in_html_anchor_text(self) -> None:
        html = (
            '<a href="https://malicious.xyz/verify">click</a> '
            'and <a href="https://legit.com/">home</a>'
        )
        urls = extract_urls(html)
        assert any("malicious.xyz" in u for u in urls)
        assert any("legit.com" in u for u in urls)


# ---------------------------------------------------------------------------
# parse_url — structural flag tests
# ---------------------------------------------------------------------------


class TestParseUrl:
    def test_homoglyph_domain_detected(self) -> None:
        # Domain contains Cyrillic 'а' (U+0430) which looks like Latin 'a'
        url = "https://\u0430pple.com/reset"
        result = parse_url(url, SAMPLE_TLD_LIST, SAMPLE_HOMOGLYPH_MAP)
        assert result.has_homoglyph is True

    def test_clean_ascii_domain_no_homoglyph(self) -> None:
        url = "https://apple.com/reset"
        result = parse_url(url, SAMPLE_TLD_LIST, SAMPLE_HOMOGLYPH_MAP)
        assert result.has_homoglyph is False

    def test_high_risk_tld_xyz(self) -> None:
        url = "https://evil.xyz/steal"
        result = parse_url(url, SAMPLE_TLD_LIST, SAMPLE_HOMOGLYPH_MAP)
        assert result.has_high_risk_tld is True

    def test_safe_tld_com_not_flagged(self) -> None:
        url = "https://example.com/page"
        result = parse_url(url, SAMPLE_TLD_LIST, SAMPLE_HOMOGLYPH_MAP)
        assert result.has_high_risk_tld is False

    def test_ip_literal_ipv4(self) -> None:
        url = "http://192.168.1.1/path"
        result = parse_url(url, SAMPLE_TLD_LIST, SAMPLE_HOMOGLYPH_MAP)
        assert result.has_ip_literal is True

    def test_ip_literal_public_ipv4(self) -> None:
        url = "http://8.8.8.8/dns"
        result = parse_url(url, SAMPLE_TLD_LIST, SAMPLE_HOMOGLYPH_MAP)
        assert result.has_ip_literal is True

    def test_hostname_not_ip_literal(self) -> None:
        url = "https://example.com/page"
        result = parse_url(url, SAMPLE_TLD_LIST, SAMPLE_HOMOGLYPH_MAP)
        assert result.has_ip_literal is False

    def test_subdomain_count_multiple_subdomains(self) -> None:
        # a.b.c.example.com → 3 subdomains (a, b, c)
        url = "https://a.b.c.example.com/path"
        result = parse_url(url, SAMPLE_TLD_LIST, SAMPLE_HOMOGLYPH_MAP)
        assert result.subdomain_count == 3

    def test_subdomain_count_single_subdomain(self) -> None:
        url = "https://www.example.com/page"
        result = parse_url(url, SAMPLE_TLD_LIST, SAMPLE_HOMOGLYPH_MAP)
        assert result.subdomain_count == 1

    def test_subdomain_count_no_subdomain(self) -> None:
        url = "https://example.com/page"
        result = parse_url(url, SAMPLE_TLD_LIST, SAMPLE_HOMOGLYPH_MAP)
        assert result.subdomain_count == 0

    def test_encoded_domain_percent_encoded(self) -> None:
        # %2F in host position
        url = "https://evil%2Fexample.com/path"
        result = parse_url(url, SAMPLE_TLD_LIST, SAMPLE_HOMOGLYPH_MAP)
        assert result.has_encoded_domain is True

    def test_no_encoded_chars_in_clean_url(self) -> None:
        url = "https://example.com/path?q=hello%20world"
        result = parse_url(url, SAMPLE_TLD_LIST, SAMPLE_HOMOGLYPH_MAP)
        # Percent encoding in query string is fine; host has no encoded chars
        assert result.has_encoded_domain is False

    def test_clean_https_url_all_flags_false(self) -> None:
        url = "https://www.example.com/about"
        result = parse_url(url, SAMPLE_TLD_LIST, SAMPLE_HOMOGLYPH_MAP)
        assert result.has_homoglyph is False
        assert result.has_high_risk_tld is False
        assert result.has_ip_literal is False
        assert result.subdomain_count == 1  # 'www' is one subdomain
        assert result.has_encoded_domain is False

    def test_clean_https_no_subdomain_all_flags_false(self) -> None:
        url = "https://example.com/about"
        result = parse_url(url, SAMPLE_TLD_LIST, SAMPLE_HOMOGLYPH_MAP)
        assert result.has_homoglyph is False
        assert result.has_high_risk_tld is False
        assert result.has_ip_literal is False
        assert result.subdomain_count == 0
        assert result.has_encoded_domain is False

    def test_parsed_fields_populated(self) -> None:
        url = "https://sub.example.com/path/to/page?q=test"
        result = parse_url(url, SAMPLE_TLD_LIST, SAMPLE_HOMOGLYPH_MAP)
        assert result.raw == url
        assert result.scheme == "https"
        assert result.full_host == "sub.example.com"
        assert result.registrable_domain == "example.com"
        assert result.path == "/path/to/page"
        assert result.query == "q=test"

    def test_http_scheme_recorded(self) -> None:
        url = "http://example.com/page"
        result = parse_url(url, SAMPLE_TLD_LIST, SAMPLE_HOMOGLYPH_MAP)
        assert result.scheme == "http"

    def test_ip_literal_subdomain_count_zero(self) -> None:
        # IP literals have no subdomains in the domain-label sense
        url = "http://10.0.0.1/admin"
        result = parse_url(url, SAMPLE_TLD_LIST, SAMPLE_HOMOGLYPH_MAP)
        assert result.has_ip_literal is True
        assert result.subdomain_count == 0

    def test_tk_tld_flagged(self) -> None:
        url = "https://free-site.tk/landing"
        result = parse_url(url, SAMPLE_TLD_LIST, SAMPLE_HOMOGLYPH_MAP)
        assert result.has_high_risk_tld is True

    def test_empty_tld_list_no_flag(self) -> None:
        url = "https://evil.xyz/steal"
        result = parse_url(url, EMPTY_TLD_LIST, SAMPLE_HOMOGLYPH_MAP)
        assert result.has_high_risk_tld is False

    def test_empty_homoglyph_map_no_flag(self) -> None:
        url = "https://\u0430pple.com/reset"
        result = parse_url(url, SAMPLE_TLD_LIST, EMPTY_HOMOGLYPH_MAP)
        assert result.has_homoglyph is False


# ---------------------------------------------------------------------------
# Reference dataset loading & detection integration tests
# ---------------------------------------------------------------------------


class TestReferenceDatasets:
    def test_load_suspicious_tlds_from_default_file(self) -> None:
        tlds = load_suspicious_tlds()
        assert len(tlds) >= 20
        required_minimum = [
            "xyz",
            "tk",
            "ml",
            "ga",
            "cf",
            "gq",
            "top",
            "click",
            "link",
            "work",
            "loan",
            "men",
            "win",
            "download",
            "stream",
            "buzz",
            "racing",
            "icu",
            "cam",
            "country",
        ]
        for tld in required_minimum:
            assert tld in tlds, f"Expected required TLD '{tld}' in loaded set"
        # Ensure no leading dots
        for tld in tlds:
            assert not tld.startswith("."), f"TLD '{tld}' should not have leading dot"

    def test_load_homoglyph_map_from_default_file(self) -> None:
        homoglyphs = load_homoglyph_map()
        assert len(homoglyphs) > 0

        # Required Cyrillic examples
        assert homoglyphs.get("а") == "a"
        assert homoglyphs.get("о") == "o"
        assert homoglyphs.get("р") == "p"
        assert homoglyphs.get("с") == "c"
        assert homoglyphs.get("е") == "e"
        assert homoglyphs.get("х") == "x"
        assert homoglyphs.get("у") == "y"
        assert homoglyphs.get("і") == "i"

        # Required Greek examples
        assert homoglyphs.get("α") == "a"
        assert homoglyphs.get("ο") == "o"
        assert homoglyphs.get("ν") == "v"

    def test_parse_url_with_loaded_tlds(self) -> None:
        tlds = load_suspicious_tlds()
        homoglyphs = load_homoglyph_map()

        res_buzz = parse_url("https://account-verify.buzz/login", tlds, homoglyphs)
        assert res_buzz.has_high_risk_tld is True

        res_icu = parse_url("https://secure-login.icu/auth", tlds, homoglyphs)
        assert res_icu.has_high_risk_tld is True

        res_com = parse_url("https://legitimate-service.com/login", tlds, homoglyphs)
        assert res_com.has_high_risk_tld is False

    def test_parse_url_with_loaded_homoglyphs(self) -> None:
        tlds = load_suspicious_tlds()
        homoglyphs = load_homoglyph_map()

        # Cyrillic 'а' (U+0430) spoofing 'apple.com'
        cyrillic_url = "https://\u0430pple.com/login"
        res_cyrillic = parse_url(cyrillic_url, tlds, homoglyphs)
        assert res_cyrillic.has_homoglyph is True

        # Greek 'ο' (U+03BF) spoofing 'google.com'
        greek_url = "https://g\u03bf\u03bfgle.com/search"
        res_greek = parse_url(greek_url, tlds, homoglyphs)
        assert res_greek.has_homoglyph is True

        # Normal clean ASCII domain
        clean_url = "https://apple.com/login"
        res_clean = parse_url(clean_url, tlds, homoglyphs)
        assert res_clean.has_homoglyph is False

    def test_missing_files_handled_gracefully(self, tmp_path) -> None:
        missing_file = tmp_path / "does_not_exist.txt"
        assert load_suspicious_tlds(missing_file) == frozenset()
        assert load_homoglyph_map(missing_file) == {}
