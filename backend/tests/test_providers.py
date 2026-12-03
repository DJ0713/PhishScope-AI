"""
Mocked unit tests for URLhaus, PhishTank, and OpenPhish threat-intelligence adapters.
"""

from __future__ import annotations

import socket
from pathlib import Path
from unittest.mock import patch

import httpx

from agents.providers import (
    load_openphish_feed,
    query_openphish,
    query_phishtank,
    query_urlhaus,
)
from detection.safe_fetch import SafeFetchProxy

_FAKE_DNS = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]


class TestUrlhausProvider:
    _HOST = "urlhaus-api.abuse.ch"

    def test_confirmed_malware_match(self) -> None:
        target = "https://evil.example/drop.exe"
        seen_headers: list[dict[str, str]] = []

        def handler(req: httpx.Request) -> httpx.Response:
            seen_headers.append(dict(req.headers))
            return httpx.Response(
                200,
                headers={"Content-Type": "application/json"},
                json={
                    "query_status": "ok",
                    "url_status": "online",
                    "threat": "malware_download",
                    "urlhaus_reference": "https://urlhaus.abuse.ch/url/123/",
                },
            )

        proxy = SafeFetchProxy(
            approved_hosts={self._HOST},
            transport=httpx.MockTransport(handler),
        )
        with patch("socket.getaddrinfo", return_value=_FAKE_DNS):
            res = query_urlhaus([target, target], proxy, auth_key="secret-urlhaus-key")

        assert res.status == "matched"
        assert len(res.signals) == 1
        assert len(seen_headers) == 1  # Duplicate URL deduplicated
        assert seen_headers[0].get("auth-key") == "secret-urlhaus-key"
        sig = res.signals[0]
        assert sig.id == "urlhaus_match"
        assert sig.weight == 50
        assert "malware_download" in sig.evidence
        assert "secret-urlhaus-key" not in sig.evidence

    def test_no_match(self) -> None:
        def handler(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={"Content-Type": "application/json"},
                json={"query_status": "no_results"},
            )

        proxy = SafeFetchProxy(
            approved_hosts={self._HOST},
            transport=httpx.MockTransport(handler),
        )
        with patch("socket.getaddrinfo", return_value=_FAKE_DNS):
            res = query_urlhaus(["https://example.com"], proxy)

        assert res.status == "no_match"
        assert res.signals == []

    def test_invalid_response_and_http_error(self) -> None:
        def bad_json(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(200, headers={"Content-Type": "application/json"}, text="{bad")

        proxy = SafeFetchProxy(
            approved_hosts={self._HOST},
            transport=httpx.MockTransport(bad_json),
        )
        with patch("socket.getaddrinfo", return_value=_FAKE_DNS):
            res = query_urlhaus(["https://example.com"], proxy)

        assert res.status == "failed"
        assert len(res.signals) == 1
        assert res.signals[0].id == "external_ti_lookup_failed"
        assert res.signals[0].weight == 0

    def test_timeout_and_credential_sanitization(self, caplog) -> None:
        secret = "urlhaus-secret-999"

        def timeout_handler(_req: httpx.Request) -> httpx.Response:
            raise httpx.ReadTimeout(f"Timeout with key {secret}")

        proxy = SafeFetchProxy(
            approved_hosts={self._HOST},
            transport=httpx.MockTransport(timeout_handler),
        )
        with caplog.at_level("WARNING"), patch("socket.getaddrinfo", return_value=_FAKE_DNS):
            res = query_urlhaus(["https://example.com"], proxy, auth_key=secret)

        assert res.status == "failed"
        assert secret not in res.signals[0].evidence
        assert secret not in caplog.text


class TestPhishTankProvider:
    _HOST = "checkurl.phishtank.com"

    def test_confirmed_valid_phishing_url(self) -> None:
        target = "https://phish.example/login"

        def handler(req: httpx.Request) -> httpx.Response:
            assert req.headers.get("user-agent") == "phishtank/phishscope-ai"
            return httpx.Response(
                200,
                headers={"Content-Type": "application/json"},
                json={
                    "results": {
                        "url": target,
                        "in_database": True,
                        "phish_id": "98765",
                        "phish_detail_page": "https://www.phishtank.com/phish_detail.php?phish_id=98765",
                        "valid": "y",
                    }
                },
            )

        proxy = SafeFetchProxy(
            approved_hosts={self._HOST},
            transport=httpx.MockTransport(handler),
        )
        with patch("socket.getaddrinfo", return_value=_FAKE_DNS):
            res = query_phishtank([target], proxy, api_key="pt-secret-key")

        assert res.status == "matched"
        assert len(res.signals) == 1
        sig = res.signals[0]
        assert sig.id == "phishtank_match"
        assert sig.weight == 50
        assert "98765" in sig.evidence
        assert "pt-secret-key" not in sig.evidence

    def test_invalid_or_unverified_url_is_no_match(self) -> None:
        def handler(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={"Content-Type": "application/json"},
                json={"results": {"in_database": True, "valid": "n"}},
            )

        proxy = SafeFetchProxy(
            approved_hosts={self._HOST},
            transport=httpx.MockTransport(handler),
        )
        with patch("socket.getaddrinfo", return_value=_FAKE_DNS):
            res = query_phishtank(["https://example.com"], proxy)

        assert res.status == "no_match"
        assert res.signals == []

    def test_malformed_response_records_failure(self) -> None:
        def handler(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={"Content-Type": "application/json"},
                json={"unexpected": "schema"},
            )

        proxy = SafeFetchProxy(
            approved_hosts={self._HOST},
            transport=httpx.MockTransport(handler),
        )
        with patch("socket.getaddrinfo", return_value=_FAKE_DNS):
            res = query_phishtank(["https://example.com"], proxy)

        assert res.status == "failed"
        assert res.signals[0].id == "external_ti_lookup_failed"
        assert res.signals[0].weight == 0


class TestOpenPhishProvider:
    def test_exact_match_and_no_match(self, tmp_path: Path) -> None:
        feed_file = tmp_path / "openphish_feed.txt"
        feed_file.write_text(
            "# comment\nhttps://phish.example/login\n\nhttps://other.example/auth\n",
            encoding="utf-8",
        )
        feed = load_openphish_feed(feed_file)

        match_res = query_openphish(["https://phish.example/login"], feed)
        assert match_res.status == "matched"
        assert len(match_res.signals) == 1
        assert match_res.signals[0].id == "openphish_match"
        assert match_res.signals[0].weight == 50

        no_match_res = query_openphish(["https://clean.example/"], feed)
        assert no_match_res.status == "no_match"
        assert no_match_res.signals == []
        assert "safe" not in no_match_res.detail.lower()

    def test_missing_or_unreadable_feed_unavailable(self, tmp_path: Path) -> None:
        missing = tmp_path / "does_not_exist.txt"
        feed = load_openphish_feed(missing)
        res = query_openphish(["https://example.com"], feed)
        assert res.status == "unavailable"
        assert res.signals == []

    def test_disabled_openphish_skipped(self) -> None:
        res = query_openphish(
            ["https://example.com"], frozenset({"https://example.com"}), enabled=False
        )
        assert res.status == "skipped"
        assert res.signals == []


def test_one_provider_failing_does_not_block_others(tmp_path: Path) -> None:
    """URLhaus failure must not prevent OpenPhish from matching independently."""

    def failing_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            500, headers={"Content-Type": "application/json"}, json={"error": "err"}
        )

    proxy = SafeFetchProxy(
        approved_hosts={"urlhaus-api.abuse.ch"},
        transport=httpx.MockTransport(failing_handler),
    )
    feed = frozenset({"https://phish.example/login"})

    with patch("socket.getaddrinfo", return_value=_FAKE_DNS):
        uh_res = query_urlhaus(["https://phish.example/login"], proxy)
        op_res = query_openphish(["https://phish.example/login"], feed)

    assert uh_res.status == "failed"
    assert op_res.status == "matched"
    assert op_res.signals[0].id == "openphish_match"
