"""
Tests for detection/safe_fetch.py (Task 11 — SafeFetchProxy).

All network and DNS operations are mocked using unittest.mock and httpx.MockTransport.
Zero live external network requests are made.
"""

from __future__ import annotations

import socket
from unittest.mock import patch

import httpx
import pytest

from detection.safe_fetch import SafeFetchError, SafeFetchProxy

# ---------------------------------------------------------------------------
# Test Fixtures & Constants
# ---------------------------------------------------------------------------

APPROVED_HOSTS = frozenset({"api.threatintel.example.com", "ti-service.org"})


def _mock_dns_ip(ip: str):
    """Return a mock socket.getaddrinfo result for a given IP."""
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    return [(family, socket.SOCK_STREAM, 6, "", (ip, 443))]


# ---------------------------------------------------------------------------
# Host Allowlist & Scheme Enforcement Tests
# ---------------------------------------------------------------------------


class TestHostAndSchemeEnforcement:
    def test_approved_host_allowed(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={"Content-Type": "application/json"},
                text='{"status": "ok"}',
            )

        proxy = SafeFetchProxy(
            approved_hosts=APPROVED_HOSTS,
            transport=httpx.MockTransport(handler),
        )

        with patch("socket.getaddrinfo", return_value=_mock_dns_ip("93.184.216.34")):
            resp = proxy.get("https://api.threatintel.example.com/check?domain=bad.com")
            assert resp.status_code == 200
            assert resp.body == '{"status": "ok"}'

    def test_unapproved_host_rejected(self) -> None:
        proxy = SafeFetchProxy(approved_hosts=APPROVED_HOSTS)
        with pytest.raises(SafeFetchError, match="not in approved hosts list"):
            proxy.get("https://evil.attacker.com/steal")

    def test_hostname_suffix_spoofing_rejected(self) -> None:
        proxy = SafeFetchProxy(approved_hosts=APPROVED_HOSTS)
        # Suffix trick: attacker appends approved host to their domain
        with pytest.raises(SafeFetchError, match="not in approved hosts list"):
            proxy.get("https://api.threatintel.example.com.evil.com/data")

        # Prefix trick: approved host is a subdomain of attacker domain
        with pytest.raises(SafeFetchError, match="not in approved hosts list"):
            proxy.get("https://subdomain.api.threatintel.example.com/data")

    def test_http_scheme_rejected(self) -> None:
        proxy = SafeFetchProxy(approved_hosts=APPROVED_HOSTS)
        with pytest.raises(SafeFetchError, match="SafeFetchProxy only permits 'https'"):
            proxy.get("http://api.threatintel.example.com/data")

    def test_ftp_and_file_schemes_rejected(self) -> None:
        proxy = SafeFetchProxy(approved_hosts=APPROVED_HOSTS)
        with pytest.raises(SafeFetchError, match="SafeFetchProxy only permits 'https'"):
            proxy.get("ftp://api.threatintel.example.com/data")
        with pytest.raises(SafeFetchError, match="SafeFetchProxy only permits 'https'"):
            proxy.get("file:///etc/passwd")


# ---------------------------------------------------------------------------
# DNS & IP Blocking Tests
# ---------------------------------------------------------------------------


class TestDnsAndIpBlocking:
    @pytest.mark.parametrize(
        "blocked_ip",
        [
            "10.0.0.1",  # RFC 1918 10/8
            "10.254.1.1",
            "172.16.0.1",  # RFC 1918 172.16/12
            "172.31.255.255",
            "192.168.1.1",  # RFC 1918 192.168/16
            "192.168.100.5",
            "127.0.0.1",  # Loopback IPv4
            "127.1.2.3",
            "169.254.1.1",  # Link-Local IPv4
            "100.64.0.1",  # CGNAT RFC 6598
            "0.0.0.0",  # Zero network
            "192.0.2.1",  # TEST-NET-1
            "198.51.100.1",  # TEST-NET-2
            "203.0.113.1",  # TEST-NET-3
            "224.0.0.1",  # Multicast
            "240.0.0.1",  # Reserved
            "::1",  # Loopback IPv6
            "fc00::1",  # Unique-Local IPv6 (ULA)
            "fd12:3456::1",  # Unique-Local IPv6
            "fe80::1",  # Link-Local IPv6
            "ff02::1",  # Multicast IPv6
            "::ffff:127.0.0.1",  # IPv4-mapped IPv6 loopback
            "::ffff:10.0.0.1",  # IPv4-mapped IPv6 private
        ],
    )
    def test_blocked_ips_raise_safefetcherror(self, blocked_ip: str) -> None:
        proxy = SafeFetchProxy(approved_hosts=APPROVED_HOSTS)
        with patch("socket.getaddrinfo", return_value=_mock_dns_ip(blocked_ip)):
            with pytest.raises(SafeFetchError, match="blocked"):
                proxy.get("https://api.threatintel.example.com/data")

    def test_dns_resolution_failure_fails_closed(self) -> None:
        proxy = SafeFetchProxy(approved_hosts=APPROVED_HOSTS)
        with patch(
            "socket.getaddrinfo",
            side_effect=socket.gaierror(socket.EAI_NONAME, "Name or service not known"),
        ):
            with pytest.raises(SafeFetchError, match="DNS resolution failed"):
                proxy.get("https://api.threatintel.example.com/data")

    def test_dns_empty_records_fails_closed(self) -> None:
        proxy = SafeFetchProxy(approved_hosts=APPROVED_HOSTS)
        with patch("socket.getaddrinfo", return_value=[]):
            with pytest.raises(SafeFetchError, match="No DNS records returned"):
                proxy.get("https://api.threatintel.example.com/data")

    def test_dns_rebinding_protection(self) -> None:
        """
        Verify that resolution and validation occur before any request.

        Asserts that:
        1. The request URL host dispatched to the transport equals the pre-resolved IP.
        2. The original hostname is preserved in the Host header.
        3. The original hostname is preserved in the sni_hostname extension for TLS SNI.
        4. DNS resolution is performed once and not repeated before connection dispatch.

        Note: MockTransport intercepts at HTTP client layer; real socket-level DNS pinning
        is enforced in production by HTTPX connecting to the IP target URL while supplying SNI.
        """
        resolved_ip = "93.184.216.34"
        observed_requests: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            observed_requests.append(request)
            assert request.url.host == resolved_ip
            assert request.headers.get("Host") == "api.threatintel.example.com"
            assert request.extensions.get("sni_hostname") == "api.threatintel.example.com"
            return httpx.Response(
                200,
                headers={"Content-Type": "application/json"},
                text='{"rebound": false}',
            )

        proxy = SafeFetchProxy(
            approved_hosts=APPROVED_HOSTS,
            transport=httpx.MockTransport(handler),
        )

        with patch("socket.getaddrinfo", return_value=_mock_dns_ip(resolved_ip)) as mock_dns:
            resp = proxy.get("https://api.threatintel.example.com/data")
            assert resp.status_code == 200
            assert resp.body == '{"rebound": false}'
            mock_dns.assert_called_once()
            assert len(observed_requests) == 1
            assert observed_requests[0].url.host == resolved_ip
            assert observed_requests[0].headers.get("Host") == "api.threatintel.example.com"
            assert (
                observed_requests[0].extensions.get("sni_hostname") == "api.threatintel.example.com"
            )

    def test_scoped_ipv6_zone_identifier_rejected(self) -> None:
        """Verify that scoped IPv6 addresses (e.g. fe80::1%eth0 or [fe80::1%25eth0]) fail closed."""
        proxy = SafeFetchProxy(approved_hosts=frozenset({"[fe80::1%25eth0]"}))
        # Form 1: Bracketed URL with percent-encoded zone ID
        with pytest.raises(SafeFetchError, match="blocked or non-global range"):
            proxy.get("https://[fe80::1%25eth0]/status")

    def test_malformed_scoped_ipv6_fails_closed(self) -> None:
        """Verify that malformed scoped addresses fail closed with SafeFetchError."""
        proxy = SafeFetchProxy(approved_hosts=frozenset({"notanip%eth0"}))
        with pytest.raises(SafeFetchError, match="Malformed"):
            proxy.get("https://[notanip%eth0]/status")


# ---------------------------------------------------------------------------
# Redirect Handling Tests
# ---------------------------------------------------------------------------


class TestRedirectHandling:
    def test_safe_redirect_followed(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/old":
                return httpx.Response(
                    302,
                    headers={"Location": "https://api.threatintel.example.com/new"},
                )
            return httpx.Response(
                200,
                headers={"Content-Type": "application/json"},
                text='{"redirected": true}',
            )

        proxy = SafeFetchProxy(
            approved_hosts=APPROVED_HOSTS,
            transport=httpx.MockTransport(handler),
        )

        with patch("socket.getaddrinfo", return_value=_mock_dns_ip("93.184.216.34")):
            resp = proxy.get("https://api.threatintel.example.com/old")
            assert resp.status_code == 200
            assert resp.body == '{"redirected": true}'

    def test_redirect_to_non_approved_host_rejected(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                302,
                headers={"Location": "https://attacker.com/phish"},
            )

        proxy = SafeFetchProxy(
            approved_hosts=APPROVED_HOSTS,
            transport=httpx.MockTransport(handler),
        )

        with patch("socket.getaddrinfo", return_value=_mock_dns_ip("93.184.216.34")):
            with pytest.raises(SafeFetchError, match="not in approved hosts list"):
                proxy.get("https://api.threatintel.example.com/redirect")

    def test_redirect_to_private_ip_rejected(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                302,
                headers={"Location": "https://ti-service.org/internal"},
            )

        proxy = SafeFetchProxy(
            approved_hosts=APPROVED_HOSTS,
            transport=httpx.MockTransport(handler),
        )

        # First DNS lookup is public; second DNS lookup for redirect target resolves to RFC 1918
        dns_responses = [
            _mock_dns_ip("93.184.216.34"),
            _mock_dns_ip("192.168.1.1"),
        ]
        with patch("socket.getaddrinfo", side_effect=dns_responses):
            with pytest.raises(SafeFetchError, match="blocked"):
                proxy.get("https://api.threatintel.example.com/start")

    def test_https_downgrade_redirect_rejected(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                302,
                headers={"Location": "http://api.threatintel.example.com/downgrade"},
            )

        proxy = SafeFetchProxy(
            approved_hosts=APPROVED_HOSTS,
            transport=httpx.MockTransport(handler),
        )

        with patch("socket.getaddrinfo", return_value=_mock_dns_ip("93.184.216.34")):
            with pytest.raises(SafeFetchError, match="HTTPS to HTTP downgrade"):
                proxy.get("https://api.threatintel.example.com/secure")

    def test_exceeded_redirect_limit_raises_safefetcherror(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            # Endless redirect loop on approved host
            return httpx.Response(
                302,
                headers={"Location": f"{request.url.path}1"},
            )

        proxy = SafeFetchProxy(
            approved_hosts=APPROVED_HOSTS,
            max_redirects=3,
            transport=httpx.MockTransport(handler),
        )

        with patch("socket.getaddrinfo", return_value=_mock_dns_ip("93.184.216.34")):
            with pytest.raises(SafeFetchError, match="Exceeded maximum redirect limit"):
                proxy.get("https://api.threatintel.example.com/loop")


# ---------------------------------------------------------------------------
# Response Size & Content-Type Filtering Tests
# ---------------------------------------------------------------------------


class TestResponseContentAndSize:
    def test_streaming_response_size_exceeded_raises_safefetcherror(self) -> None:
        # 100 bytes limit
        proxy = SafeFetchProxy(
            approved_hosts=APPROVED_HOSTS,
            max_response_bytes=100,
            transport=httpx.MockTransport(
                lambda req: httpx.Response(
                    200,
                    headers={"Content-Type": "application/json"},
                    content=b"A" * 200,
                )
            ),
        )

        with patch("socket.getaddrinfo", return_value=_mock_dns_ip("93.184.216.34")):
            with pytest.raises(SafeFetchError, match="exceeded size limit"):
                proxy.get("https://api.threatintel.example.com/large")

    def test_disallowed_content_type_rejected(self) -> None:
        proxy = SafeFetchProxy(
            approved_hosts=APPROVED_HOSTS,
            transport=httpx.MockTransport(
                lambda req: httpx.Response(
                    200,
                    headers={"Content-Type": "text/html; charset=utf-8"},
                    text="<html><body>Hello</body></html>",
                )
            ),
        )

        with patch("socket.getaddrinfo", return_value=_mock_dns_ip("93.184.216.34")):
            with pytest.raises(SafeFetchError, match="Disallowed Content-Type 'text/html"):
                proxy.get("https://api.threatintel.example.com/html")

    def test_allowed_content_types_succeed(self) -> None:
        # application/json
        json_proxy = SafeFetchProxy(
            approved_hosts=APPROVED_HOSTS,
            transport=httpx.MockTransport(
                lambda req: httpx.Response(
                    200,
                    headers={"Content-Type": "application/json; charset=utf-8"},
                    text='{"threat": "none"}',
                )
            ),
        )
        with patch("socket.getaddrinfo", return_value=_mock_dns_ip("93.184.216.34")):
            resp_json = json_proxy.get("https://api.threatintel.example.com/json")
            assert resp_json.status_code == 200
            assert resp_json.body == '{"threat": "none"}'
            assert "application/json" in resp_json.content_type

        # text/plain
        plain_proxy = SafeFetchProxy(
            approved_hosts=APPROVED_HOSTS,
            transport=httpx.MockTransport(
                lambda req: httpx.Response(
                    200,
                    headers={"Content-Type": "text/plain"},
                    text="benign indicator",
                )
            ),
        )
        with patch("socket.getaddrinfo", return_value=_mock_dns_ip("93.184.216.34")):
            resp_plain = plain_proxy.get("https://api.threatintel.example.com/plain")
            assert resp_plain.status_code == 200
            assert resp_plain.body == "benign indicator"


# ---------------------------------------------------------------------------
# Network Errors & Timeout Tests
# ---------------------------------------------------------------------------


class TestTimeoutsAndNetworkErrors:
    def test_timeout_raises_safefetcherror(self) -> None:
        def timeout_handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ReadTimeout("Read timed out")

        proxy = SafeFetchProxy(
            approved_hosts=APPROVED_HOSTS,
            timeout_seconds=2.0,
            transport=httpx.MockTransport(timeout_handler),
        )

        with patch("socket.getaddrinfo", return_value=_mock_dns_ip("93.184.216.34")):
            with pytest.raises(SafeFetchError, match="timed out"):
                proxy.get("https://api.threatintel.example.com/hang")

    def test_connection_error_raises_safefetcherror(self) -> None:
        def error_handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("Connection refused")

        proxy = SafeFetchProxy(
            approved_hosts=APPROVED_HOSTS,
            transport=httpx.MockTransport(error_handler),
        )

        with patch("socket.getaddrinfo", return_value=_mock_dns_ip("93.184.216.34")):
            with pytest.raises(SafeFetchError, match="Network error fetching"):
                proxy.get("https://api.threatintel.example.com/refused")


class TestPostSupport:
    """Tests for SafeFetchProxy.post() security controls and payload handling."""

    _APPROVED_HOST = "api.threatintel.example.com"
    _FAKE_DNS = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]

    def test_successful_form_encoded_post(self):
        captured: dict[str, object] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            captured["method"] = request.method
            captured["body"] = request.content.decode("utf-8")
            captured["host"] = request.headers.get("Host")
            return httpx.Response(
                200,
                headers={"Content-Type": "application/json"},
                json={"query_status": "ok"},
            )

        proxy = SafeFetchProxy(
            approved_hosts={self._APPROVED_HOST},
            transport=httpx.MockTransport(handler),
        )
        with patch("socket.getaddrinfo", return_value=self._FAKE_DNS):
            resp = proxy.post(
                f"https://{self._APPROVED_HOST}/v1/url/",
                data={"url": "https://evil.example/payload.exe"},
            )

        assert resp.status_code == 200
        assert captured["method"] == "POST"
        assert "url=https%3A%2F%2Fevil.example%2Fpayload.exe" in str(captured["body"])
        assert captured["host"] == self._APPROVED_HOST

    def test_successful_json_post(self):
        captured: dict[str, object] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            captured["method"] = request.method
            captured["body"] = request.content.decode("utf-8")
            return httpx.Response(
                200,
                headers={"Content-Type": "application/json"},
                json={"status": "ok"},
            )

        proxy = SafeFetchProxy(
            approved_hosts={self._APPROVED_HOST},
            transport=httpx.MockTransport(handler),
        )
        with patch("socket.getaddrinfo", return_value=self._FAKE_DNS):
            resp = proxy.post(
                f"https://{self._APPROVED_HOST}/v1/check",
                json={"url": "https://evil.example"},
            )

        assert resp.status_code == 200
        assert captured["method"] == "POST"
        assert '"url":"https://evil.example"' in str(captured["body"])

    def test_post_unapproved_hostname_rejected(self):
        proxy = SafeFetchProxy(approved_hosts={self._APPROVED_HOST})
        with pytest.raises(SafeFetchError, match="not in approved hosts"):
            proxy.post("https://unapproved.example.com/v1/url/", data={"url": "https://a.com"})

    def test_post_http_scheme_rejected(self):
        proxy = SafeFetchProxy(approved_hosts={self._APPROVED_HOST})
        with pytest.raises(SafeFetchError, match="only permits 'https'"):
            proxy.post(f"http://{self._APPROVED_HOST}/v1/url/", data={"url": "https://a.com"})

    def test_post_private_and_loopback_ip_rejected(self):
        proxy = SafeFetchProxy(approved_hosts={self._APPROVED_HOST})
        for ip in ("127.0.0.1", "10.0.0.1", "192.168.1.1"):
            fake_dns = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443))]
            with patch("socket.getaddrinfo", return_value=fake_dns):
                with pytest.raises(SafeFetchError):
                    proxy.post(
                        f"https://{self._APPROVED_HOST}/v1/url/",
                        data={"url": "https://a.com"},
                    )

    def test_post_dns_rebinding_protection(self):
        seen_urls: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen_urls.append(str(request.url))
            return httpx.Response(
                200,
                headers={"Content-Type": "application/json"},
                json={"ok": True},
            )

        proxy = SafeFetchProxy(
            approved_hosts={self._APPROVED_HOST},
            transport=httpx.MockTransport(handler),
        )
        with patch("socket.getaddrinfo", return_value=self._FAKE_DNS):
            proxy.post(f"https://{self._APPROVED_HOST}/v1/url/", data={"url": "https://a.com"})

        assert seen_urls[0].startswith("https://93.184.216.34/")

    def test_post_redirect_rejected(self):
        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                302,
                headers={"Location": f"https://{self._APPROVED_HOST}/other"},
            )

        proxy = SafeFetchProxy(
            approved_hosts={self._APPROVED_HOST},
            transport=httpx.MockTransport(handler),
        )
        with patch("socket.getaddrinfo", return_value=self._FAKE_DNS):
            with pytest.raises(SafeFetchError, match="Redirects are not permitted for POST"):
                proxy.post(f"https://{self._APPROVED_HOST}/v1/url/", data={"url": "https://a.com"})

    def test_post_response_size_limit(self):
        oversized = b"x" * (5 * 1024 * 1024 + 10)

        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={"Content-Type": "application/json"},
                content=oversized,
            )

        proxy = SafeFetchProxy(
            approved_hosts={self._APPROVED_HOST},
            transport=httpx.MockTransport(handler),
        )
        with patch("socket.getaddrinfo", return_value=self._FAKE_DNS):
            with pytest.raises(SafeFetchError, match="exceeded size limit"):
                proxy.post(f"https://{self._APPROVED_HOST}/v1/url/", data={"url": "https://a.com"})

    def test_post_invalid_content_type_rejected(self):
        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html"},
                text="<html>error</html>",
            )

        proxy = SafeFetchProxy(
            approved_hosts={self._APPROVED_HOST},
            transport=httpx.MockTransport(handler),
        )
        with patch("socket.getaddrinfo", return_value=self._FAKE_DNS):
            with pytest.raises(SafeFetchError, match="Disallowed Content-Type"):
                proxy.post(f"https://{self._APPROVED_HOST}/v1/url/", data={"url": "https://a.com"})

    def test_post_timeout_raises_safefetcherror(self):
        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ReadTimeout("Timed out", request=request)

        proxy = SafeFetchProxy(
            approved_hosts={self._APPROVED_HOST},
            transport=httpx.MockTransport(handler),
        )
        with patch("socket.getaddrinfo", return_value=self._FAKE_DNS):
            with pytest.raises(SafeFetchError, match="timed out"):
                proxy.post(f"https://{self._APPROVED_HOST}/v1/url/", data={"url": "https://a.com"})

    def test_post_request_body_size_limit(self):
        proxy = SafeFetchProxy(approved_hosts={self._APPROVED_HOST})
        oversized_body = "a" * (1 * 1024 * 1024 + 1)
        with pytest.raises(SafeFetchError, match="Request body exceeded size limit"):
            proxy.post(f"https://{self._APPROVED_HOST}/v1/url/", data=oversized_body)
