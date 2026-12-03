"""
Tests for agents/threat_intel.py (Task 14 — Threat Intelligence Agent).

All tests run locally with mock data and constructor-injected SafeFetchProxy instances.
Zero live external network requests are made.
"""

from __future__ import annotations

import socket
from unittest.mock import patch

import httpx

from agents.context import InvestigationContext
from agents.threat_intel import ThreatIntelAgent
from app.schemas import AnalysisRequest
from detection.models import IndicatorSignal, Ioc, ParsedUrl
from detection.safe_fetch import SafeFetchProxy
from detection.url_extractor import load_homoglyph_map, load_suspicious_tlds

# Sample datasets for testing
TEST_TLDS = frozenset({"xyz", "tk", "top", "click", "buzz", "icu"})
TEST_HOMOGLYPHS = {
    "а": "a",  # Cyrillic 'а'
    "о": "o",  # Cyrillic 'о'
    "α": "a",  # Greek 'α'
}


class TestThreatIntelAgent:
    def test_constructor_dependencies(self) -> None:
        agent = ThreatIntelAgent(
            tld_list=TEST_TLDS,
            homoglyph_map=TEST_HOMOGLYPHS,
            safe_fetch_proxy=None,
        )
        assert agent.name == "ThreatIntelAgent"
        assert agent.tld_list == TEST_TLDS
        assert agent.homoglyph_map == TEST_HOMOGLYPHS
        assert agent.safe_fetch_proxy is None

    def test_url_parsing_and_high_risk_tld_signal(self) -> None:
        agent = ThreatIntelAgent(tld_list=TEST_TLDS, homoglyph_map=TEST_HOMOGLYPHS)
        req = AnalysisRequest(url="https://paypa1-update.xyz/login")
        ctx = InvestigationContext(request=req, raw_urls=["https://paypa1-update.xyz/login"])

        result_ctx = agent.run(ctx)
        assert result_ctx is ctx
        assert len(result_ctx.parsed_urls) == 1

        parsed = result_ctx.parsed_urls[0]
        assert parsed.raw == "https://paypa1-update.xyz/login"
        assert parsed.has_high_risk_tld is True
        assert parsed.registrable_domain == "paypa1-update.xyz"

        # Signal check
        signal_ids = [s.id for s in result_ctx.signals]
        assert "high_risk_tld" in signal_ids
        tld_sig = next(s for s in result_ctx.signals if s.id == "high_risk_tld")
        assert tld_sig.weight == 20

    def test_homoglyph_detection_signal(self) -> None:
        agent = ThreatIntelAgent(tld_list=TEST_TLDS, homoglyph_map=TEST_HOMOGLYPHS)
        # Cyrillic 'а' (U+0430) spoofing apple.com
        spoofed_url = "https://\u0430pple.com/verify"
        req = AnalysisRequest(url=spoofed_url)
        ctx = InvestigationContext(request=req, raw_urls=[spoofed_url])

        agent.run(ctx)

        assert len(ctx.parsed_urls) == 1
        assert ctx.parsed_urls[0].has_homoglyph is True

        signal_ids = [s.id for s in ctx.signals]
        assert "homoglyph_domain" in signal_ids
        homo_sig = next(s for s in ctx.signals if s.id == "homoglyph_domain")
        assert homo_sig.weight == 30

    def test_ip_literal_url_signal(self) -> None:
        agent = ThreatIntelAgent(tld_list=TEST_TLDS, homoglyph_map=TEST_HOMOGLYPHS)
        ip_url = "http://192.168.1.1/admin"
        req = AnalysisRequest(url=ip_url)
        ctx = InvestigationContext(request=req, raw_urls=[ip_url])

        agent.run(ctx)

        assert len(ctx.parsed_urls) == 1
        assert ctx.parsed_urls[0].has_ip_literal is True
        assert ctx.parsed_urls[0].scheme == "http"

        signal_ids = [s.id for s in ctx.signals]
        assert "ip_literal_url" in signal_ids
        assert "http_scheme" in signal_ids

    def test_multiple_urls_handling(self) -> None:
        agent = ThreatIntelAgent(tld_list=TEST_TLDS, homoglyph_map=TEST_HOMOGLYPHS)
        urls = [
            "https://legitimate.com/home",
            "https://phish.buzz/auth",
            "https://\u0430pple.com/signin",
        ]
        req = AnalysisRequest(raw_email="Subject: Multiple Links")
        ctx = InvestigationContext(request=req, raw_urls=urls)

        agent.run(ctx)

        assert len(ctx.parsed_urls) == 3
        # Signal collection should contain signals from all URLs
        signal_ids = {s.id for s in ctx.signals}
        assert "high_risk_tld" in signal_ids
        assert "homoglyph_domain" in signal_ids

    def test_preserves_existing_context_and_deduplicates(self) -> None:
        agent = ThreatIntelAgent(tld_list=TEST_TLDS, homoglyph_map=TEST_HOMOGLYPHS)
        url = "https://phish.click/page"
        req = AnalysisRequest(url=url)

        # Pre-populate parsed_urls and signals
        existing_parsed = ParsedUrl(
            raw=url,
            scheme="https",
            registrable_domain="phish.click",
            full_host="phish.click",
            path="/page",
            query="",
            has_homoglyph=False,
            has_high_risk_tld=True,
            has_ip_literal=False,
            subdomain_count=0,
            has_encoded_domain=False,
        )
        existing_signal = IndicatorSignal(
            id="high_risk_tld",
            label="High-risk top-level domain",
            weight=20,
            evidence="Domain 'phish.click' uses a high-risk TLD",
        )
        ctx = InvestigationContext(
            request=req,
            raw_urls=[url],
            parsed_urls=[existing_parsed],
            signals=[existing_signal],
        )

        agent.run(ctx)

        # No duplication of parsed_urls or signals
        assert len(ctx.parsed_urls) == 1
        assert len(ctx.signals) == 1

    def test_safe_fetch_proxy_success_query(self) -> None:
        # Mock transport for approved TI host
        observed_urls: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            observed_urls.append(str(request.url))
            return httpx.Response(
                200,
                headers={"Content-Type": "application/json"},
                text='{"threat_score": 0, "verdict": "neutral"}',
            )

        approved_hosts = frozenset({"api.ti-provider.org"})
        proxy = SafeFetchProxy(
            approved_hosts=approved_hosts,
            transport=httpx.MockTransport(handler),
        )

        agent = ThreatIntelAgent(
            tld_list=TEST_TLDS,
            homoglyph_map=TEST_HOMOGLYPHS,
            safe_fetch_proxy=proxy,
            approved_ti_hosts=approved_hosts,
        )

        req = AnalysisRequest(url="https://clean-site.com")
        ctx = InvestigationContext(
            request=req,
            raw_urls=["https://clean-site.com"],
            iocs=[Ioc(type="domain", value="clean-site.com")],
        )

        import socket
        from unittest.mock import patch

        fake_dns = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
        with patch("socket.getaddrinfo", return_value=fake_dns):
            agent.run(ctx)

        # SafeFetchProxy was invoked for the indicator query, never for the raw submitted URL.
        # SafeFetchProxy pins the pre-resolved IP in request.url, while sending Host header.
        assert len(observed_urls) == 1
        assert "clean-site.com" in observed_urls[0]
        assert "https://93.184.216.34/v1/indicator?query=clean-site.com" in observed_urls[0]

    def test_safe_fetch_proxy_failure_degrades_gracefully(self) -> None:
        # Mock transport that returns 500 error
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                500,
                headers={"Content-Type": "application/json"},
                text='{"error": "Internal Error"}',
            )

        approved_hosts = frozenset({"api.ti-provider.org"})
        proxy = SafeFetchProxy(
            approved_hosts=approved_hosts,
            transport=httpx.MockTransport(handler),
        )

        agent = ThreatIntelAgent(
            tld_list=TEST_TLDS,
            homoglyph_map=TEST_HOMOGLYPHS,
            safe_fetch_proxy=proxy,
            approved_ti_hosts=approved_hosts,
        )

        req = AnalysisRequest(url="https://site.org")
        ctx = InvestigationContext(
            request=req,
            raw_urls=["https://site.org"],
            iocs=[Ioc(type="domain", value="site.org")],
        )

        import socket
        from unittest.mock import patch

        fake_dns = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
        with patch("socket.getaddrinfo", return_value=fake_dns):
            # Run must complete without raising an exception
            res = agent.run(ctx)
            assert res is ctx

    def test_safe_fetch_proxy_safefetcherror_logged_and_recorded(self) -> None:
        # Proxy with no mock transport connecting to unapproved destination
        approved_hosts = frozenset({"api.approved.org"})
        proxy = SafeFetchProxy(approved_hosts=approved_hosts)

        # Configure agent with different host so SafeFetchProxy rejects it
        agent = ThreatIntelAgent(
            tld_list=TEST_TLDS,
            homoglyph_map=TEST_HOMOGLYPHS,
            safe_fetch_proxy=proxy,
            approved_ti_hosts=frozenset({"unapproved.destination.org"}),
        )

        req = AnalysisRequest(url="https://domain.com")
        ctx = InvestigationContext(
            request=req,
            raw_urls=["https://domain.com"],
            iocs=[Ioc(type="domain", value="domain.com")],
        )

        agent.run(ctx)

        # Recorded failure signal without throwing exception
        failed_signals = [s for s in ctx.signals if s.id == "external_ti_lookup_failed"]
        assert len(failed_signals) == 1
        assert "external intelligence lookup failed" in failed_signals[0].evidence
        assert failed_signals[0].weight == 0

    def test_integration_with_loaded_datasets(self) -> None:
        # Test using the actual bundled dataset files
        loaded_tlds = load_suspicious_tlds()
        loaded_homoglyphs = load_homoglyph_map()

        agent = ThreatIntelAgent(
            tld_list=loaded_tlds,
            homoglyph_map=loaded_homoglyphs,
        )

        ctx = InvestigationContext(
            request=AnalysisRequest(url="https://verify.icu/auth"),
            raw_urls=["https://verify.icu/auth"],
        )

        agent.run(ctx)

        assert any(s.id == "high_risk_tld" for s in ctx.signals)


class TestGoogleSafeBrowsingV5:
    """Mocked unit tests for Google Safe Browsing API v5 URL Search integration."""

    _FAKE_DNS = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("142.250.190.10", 443))]
    _GSB_HOSTS = frozenset({"safebrowsing.googleapis.com"})
    _TEST_KEY = "AIzaSyFakeTestKeyDoNotLeak12345"

    def _run_with_mock(
        self,
        raw_urls: list[str],
        handler,
        api_key: str = _TEST_KEY,
    ) -> tuple[InvestigationContext, list[str]]:
        observed_urls: list[str] = []

        def wrapped_handler(request: httpx.Request) -> httpx.Response:
            observed_urls.append(str(request.url))
            return handler(request)

        proxy = SafeFetchProxy(
            approved_hosts=self._GSB_HOSTS,
            transport=httpx.MockTransport(wrapped_handler),
        )
        agent = ThreatIntelAgent(
            tld_list=TEST_TLDS,
            homoglyph_map=TEST_HOMOGLYPHS,
            safe_fetch_proxy=proxy,
            approved_ti_hosts=self._GSB_HOSTS,
            google_safe_browsing_api_key=api_key,
        )
        ctx = InvestigationContext(
            request=AnalysisRequest(url=raw_urls[0]),
            raw_urls=raw_urls,
        )
        with patch("socket.getaddrinfo", return_value=self._FAKE_DNS):
            agent.run(ctx)
        return ctx, observed_urls

    def test_confirmed_malware_match(self) -> None:
        target = "https://testsafebrowsing.appspot.com/s/malware.html"

        def handler(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={"Content-Type": "application/json"},
                json={
                    "threats": [{"url": target, "threatTypes": ["MALWARE"]}],
                    "cacheDuration": "300s",
                },
            )

        ctx, observed = self._run_with_mock([target], handler)
        assert len(observed) == 1
        assert "/v5/urls:search" in observed[0]
        matches = [s for s in ctx.signals if s.id == "google_safe_browsing_match"]
        assert len(matches) == 1
        assert matches[0].label == "Confirmed Google Safe Browsing threat match"
        assert matches[0].weight == 50
        assert "Google Safe Browsing" in matches[0].evidence
        assert "MALWARE" in matches[0].evidence
        assert target in matches[0].evidence
        assert self._TEST_KEY not in matches[0].evidence

    def test_confirmed_social_engineering_match(self) -> None:
        target = "https://testsafebrowsing.appspot.com/s/phishing.html"

        def handler(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={"Content-Type": "application/json"},
                json={
                    "threats": [{"url": target, "threatTypes": ["SOCIAL_ENGINEERING"]}],
                },
            )

        ctx, _ = self._run_with_mock([target], handler)
        matches = [s for s in ctx.signals if s.id == "google_safe_browsing_match"]
        assert len(matches) == 1
        assert matches[0].weight == 50
        assert "SOCIAL_ENGINEERING" in matches[0].evidence

    def test_empty_threats_response_records_neutral_status(self, caplog) -> None:
        target = "https://testsafebrowsing.appspot.com/"

        def handler(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={"Content-Type": "application/json"},
                json={"threats": []},
            )

        with caplog.at_level("INFO"):
            ctx, _ = self._run_with_mock([target], handler)

        assert not any(s.id == "google_safe_browsing_match" for s in ctx.signals)
        assert not any(s.id == "external_ti_lookup_failed" for s in ctx.signals)
        assert "No known threat match returned by Google Safe Browsing" in caplog.text
        assert "Safe" not in caplog.text.replace("Safe Browsing", "")

    def test_missing_api_key_skips_gracefully(self) -> None:
        called = False

        def handler(_req: httpx.Request) -> httpx.Response:
            nonlocal called
            called = True
            return httpx.Response(200, json={})

        ctx, _ = self._run_with_mock(["https://example.com"], handler, api_key="")
        assert called is False
        assert ctx.signals == []

    def test_http_error_records_failure_signal(self) -> None:
        def handler(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                500,
                headers={"Content-Type": "application/json"},
                json={"error": "Internal Error"},
            )

        ctx, _ = self._run_with_mock(["https://example.com"], handler)
        assert not any(s.id == "google_safe_browsing_match" for s in ctx.signals)
        fails = [s for s in ctx.signals if s.id == "external_ti_lookup_failed"]
        assert len(fails) == 1
        assert fails[0].weight == 0
        assert "HTTP 500" in fails[0].evidence

    def test_timeout_records_sanitized_failure(self, caplog) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            raise httpx.ReadTimeout(f"Timed out requesting {req.url}")

        with caplog.at_level("WARNING"):
            ctx, _ = self._run_with_mock(["https://example.com"], handler)

        fails = [s for s in ctx.signals if s.id == "external_ti_lookup_failed"]
        assert len(fails) == 1
        assert fails[0].weight == 0
        assert self._TEST_KEY not in fails[0].evidence
        assert self._TEST_KEY not in caplog.text

    def test_invalid_json_records_failure(self) -> None:
        def handler(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={"Content-Type": "application/json"},
                text="{not valid json",
            )

        ctx, _ = self._run_with_mock(["https://example.com"], handler)
        fails = [s for s in ctx.signals if s.id == "external_ti_lookup_failed"]
        assert len(fails) == 1
        assert "invalid JSON" in fails[0].evidence

    def test_invalid_response_structure_records_failure(self) -> None:
        def handler(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={"Content-Type": "application/json"},
                json={"threats": "not-a-list"},
            )

        ctx, _ = self._run_with_mock(["https://example.com"], handler)
        fails = [s for s in ctx.signals if s.id == "external_ti_lookup_failed"]
        assert len(fails) == 1
        assert "invalid response structure" in fails[0].evidence

    def test_more_than_50_urls_batched_correctly(self) -> None:
        urls = [f"https://example.com/page/{i}" for i in range(55)]
        batch_sizes: list[int] = []

        def handler(req: httpx.Request) -> httpx.Response:
            batch_sizes.append(len(req.url.params.get_list("urls")))
            return httpx.Response(
                200,
                headers={"Content-Type": "application/json"},
                json={"threats": []},
            )

        self._run_with_mock(urls, handler)
        assert batch_sizes == [50, 5]

    def test_url_encoded_api_key_sanitized_in_logs_and_evidence(self, caplog) -> None:
        special_key = "AIzaSy+Special/Key=123"

        def handler(req: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError(f"Connection failed for {req.url}")

        with caplog.at_level("WARNING"):
            ctx, _ = self._run_with_mock(["https://example.com"], handler, api_key=special_key)

        fails = [s for s in ctx.signals if s.id == "external_ti_lookup_failed"]
        assert len(fails) == 1
        assert special_key not in fails[0].evidence
        assert "AIzaSy%2B" not in fails[0].evidence
        assert "[REDACTED]" in fails[0].evidence
        assert special_key not in caplog.text
        assert "AIzaSy%2B" not in caplog.text


class TestMultiProviderThreatIntelAgent:
    """Integration tests for all four TI providers inside ThreatIntelAgent."""

    _FAKE_DNS = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]

    def test_all_four_providers_run_and_preserve_matches(self, tmp_path) -> None:
        target = "https://multi-threat.example/login"
        feed_file = tmp_path / "openphish.txt"
        feed_file.write_text(f"{target}\n", encoding="utf-8")

        def handler(req: httpx.Request) -> httpx.Response:
            host = req.headers.get("host", "")
            if host == "safebrowsing.googleapis.com":
                return httpx.Response(
                    200,
                    headers={"Content-Type": "application/json"},
                    json={"threats": [{"url": target, "threatTypes": ["SOCIAL_ENGINEERING"]}]},
                )
            if host == "urlhaus-api.abuse.ch":
                return httpx.Response(
                    200,
                    headers={"Content-Type": "application/json"},
                    json={
                        "query_status": "ok",
                        "url_status": "online",
                        "threat": "malware_download",
                    },
                )
            if host == "checkurl.phishtank.com":
                return httpx.Response(
                    200,
                    headers={"Content-Type": "application/json"},
                    json={"results": {"in_database": True, "valid": "y", "phish_id": "555"}},
                )
            return httpx.Response(404, headers={"Content-Type": "application/json"}, json={})

        approved = frozenset(
            {
                "safebrowsing.googleapis.com",
                "urlhaus-api.abuse.ch",
                "checkurl.phishtank.com",
            }
        )
        proxy = SafeFetchProxy(approved_hosts=approved, transport=httpx.MockTransport(handler))
        agent = ThreatIntelAgent(
            tld_list=TEST_TLDS,
            homoglyph_map=TEST_HOMOGLYPHS,
            safe_fetch_proxy=proxy,
            approved_ti_hosts=approved,
            google_safe_browsing_api_key="gsb-secret",
            urlhaus_auth_key="uh-secret",
            phishtank_api_key="pt-secret",
            openphish_enabled=True,
            openphish_feed_path=feed_file,
        )
        ctx = InvestigationContext(
            request=AnalysisRequest(url=target),
            raw_urls=[target, target],  # Duplicate URL
        )
        with patch("socket.getaddrinfo", return_value=self._FAKE_DNS):
            agent.run(ctx)

        sig_ids = {s.id for s in ctx.signals}
        assert {
            "google_safe_browsing_match",
            "urlhaus_match",
            "phishtank_match",
            "openphish_match",
        }.issubset(sig_ids)
        for sig in ctx.signals:
            assert "gsb-secret" not in sig.evidence
            assert "uh-secret" not in sig.evidence
            assert "pt-secret" not in sig.evidence

    def test_one_provider_failing_does_not_block_others(self, tmp_path) -> None:
        target = "https://phish-only.example/auth"
        feed_file = tmp_path / "openphish.txt"
        feed_file.write_text(f"{target}\n", encoding="utf-8")

        def handler(req: httpx.Request) -> httpx.Response:
            host = req.headers.get("host", "")
            if host == "urlhaus-api.abuse.ch":
                return httpx.Response(
                    500, headers={"Content-Type": "application/json"}, json={"error": "down"}
                )
            return httpx.Response(
                200,
                headers={"Content-Type": "application/json"},
                json={"results": {"in_database": True, "valid": "y", "phish_id": "777"}},
            )

        approved = frozenset({"urlhaus-api.abuse.ch", "checkurl.phishtank.com"})
        proxy = SafeFetchProxy(approved_hosts=approved, transport=httpx.MockTransport(handler))
        agent = ThreatIntelAgent(
            tld_list=TEST_TLDS,
            homoglyph_map=TEST_HOMOGLYPHS,
            safe_fetch_proxy=proxy,
            approved_ti_hosts=approved,
            openphish_enabled=True,
            openphish_feed_path=feed_file,
        )
        ctx = InvestigationContext(request=AnalysisRequest(url=target), raw_urls=[target])
        with patch("socket.getaddrinfo", return_value=self._FAKE_DNS):
            agent.run(ctx)

        sig_ids = {s.id for s in ctx.signals}
        assert "external_ti_lookup_failed" in sig_ids
        assert "phishtank_match" in sig_ids
        assert "openphish_match" in sig_ids
