"""
Safe outbound HTTP proxy module for PhishScope AI.

Enforces strict security controls before any network connection is attempted:
- Approved host allowlist (exact normalized matching; suffix spoofing blocked).
- DNS pre-resolution via socket.getaddrinfo and IP range validation.
- Blocking RFC 1918, loopback, link-local, multicast, reserved, and non-routable IPs.
- Connecting to validated pre-resolved IP directly (preventing DNS rebinding).
- Scheme enforcement (HTTPS only).
- Manual step-by-step redirect validation (max 5 redirects, HTTPS->HTTP downgrade blocked).
- Streaming response size enforcement (max 5 MB).
- Content-Type filtering (application/json and text/plain only).
"""

from __future__ import annotations

import ipaddress
import json as json_module
import socket
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode, urljoin, urlparse

import httpx

# ---------------------------------------------------------------------------
# Models & Exceptions
# ---------------------------------------------------------------------------


class SafeFetchError(Exception):
    """Raised for any security violation, validation error, or fetch failure."""


@dataclass(frozen=True)
class SafeFetchResponse:
    """Safe representation of an HTTP response from an approved host."""

    status_code: int
    content_type: str
    body: str  # decoded text; never raw bytes exposed to callers


# ---------------------------------------------------------------------------
# Blocked IP ranges
# ---------------------------------------------------------------------------

# Blocked IPv4 networks
_BLOCKED_IPV4_NETWORKS = [
    ipaddress.IPv4Network("0.0.0.0/8"),  # "This network" (RFC 1122)
    ipaddress.IPv4Network("10.0.0.0/8"),  # RFC 1918 Private-Use
    ipaddress.IPv4Network("100.64.0.0/10"),  # Shared Address Space (RFC 6598 CGNAT)
    ipaddress.IPv4Network("127.0.0.0/8"),  # Loopback (RFC 1122)
    ipaddress.IPv4Network("169.254.0.0/16"),  # Link-Local (RFC 3927)
    ipaddress.IPv4Network("172.16.0.0/12"),  # RFC 1918 Private-Use
    ipaddress.IPv4Network("192.0.0.0/24"),  # IETF Protocol Assignments (RFC 6890)
    ipaddress.IPv4Network("192.0.2.0/24"),  # Documentation (TEST-NET-1, RFC 5737)
    ipaddress.IPv4Network("192.168.0.0/16"),  # RFC 1918 Private-Use
    ipaddress.IPv4Network("198.18.0.0/15"),  # Benchmarking (RFC 2544)
    ipaddress.IPv4Network("198.51.100.0/24"),  # Documentation (TEST-NET-2, RFC 5737)
    ipaddress.IPv4Network("203.0.113.0/24"),  # Documentation (TEST-NET-3, RFC 5737)
    ipaddress.IPv4Network("224.0.0.0/4"),  # Multicast (RFC 5771)
    ipaddress.IPv4Network("240.0.0.0/4"),  # Reserved for Future Use (RFC 1112)
    ipaddress.IPv4Network("255.255.255.255/32"),  # Limited Broadcast (RFC 919)
]

# Blocked IPv6 networks
_BLOCKED_IPV6_NETWORKS = [
    ipaddress.IPv6Network("::/128"),  # Unspecified address (RFC 4291)
    ipaddress.IPv6Network("::1/128"),  # Loopback (RFC 4291)
    ipaddress.IPv6Network("::ffff:0:0/96"),  # IPv4-mapped address (checked by IPv4 rules)
    ipaddress.IPv6Network("64:ff9b::/96"),  # IPv4/IPv6 translation (RFC 6052)
    ipaddress.IPv6Network("100::/64"),  # Discard prefix (RFC 6666)
    ipaddress.IPv6Network("2001:db8::/32"),  # Documentation (RFC 3849)
    ipaddress.IPv6Network("fc00::/7"),  # Unique Local (RFC 4193)
    ipaddress.IPv6Network("fe80::/10"),  # Link-Local Unicast (RFC 4291)
    ipaddress.IPv6Network("ff00::/8"),  # Multicast (RFC 4291)
]

# Allowed Content-Types (mime type part only, lowercased)
_ALLOWED_CONTENT_TYPES = frozenset({"application/json", "text/plain"})

# Maximum outbound request body size (1 MB)
_MAX_REQUEST_BODY_BYTES = 1 * 1024 * 1024


def _is_ip_blocked(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if the IP address falls within any blocked network or property."""
    # Special handling for IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        return _is_ip_blocked(ip.ipv4_mapped)

    # General standard checks (private, loopback, link_local, multicast, reserved, unspecified)
    if not ip.is_global:
        return True
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved:
        return True
    if ip.is_unspecified:
        return True

    # Check explicit network ranges
    if isinstance(ip, ipaddress.IPv4Address):
        for net in _BLOCKED_IPV4_NETWORKS:
            if ip in net:
                return True
    elif isinstance(ip, ipaddress.IPv6Address):
        for net in _BLOCKED_IPV6_NETWORKS:
            if ip in net:
                return True

    return False


# ---------------------------------------------------------------------------
# SafeFetchProxy implementation
# ---------------------------------------------------------------------------


class SafeFetchProxy:
    """
    Controlled HTTP gateway for external threat intelligence lookups.

    Enforces host allowlisting, DNS pre-resolution, IP validation,
    HTTPS-only scheme, redirect re-validation, streaming byte limits,
    and MIME-type filtering.
    """

    def __init__(
        self,
        approved_hosts: frozenset[str] | set[str] | list[str],
        timeout_seconds: float = 5.0,
        max_redirects: int = 5,
        max_response_bytes: int = 5 * 1024 * 1024,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        cleaned_hosts: set[str] = set()
        for h in approved_hosts:
            if h and h.strip():
                normalized = h.strip().lower()
                cleaned_hosts.add(normalized)
                if normalized.startswith("[") and normalized.endswith("]"):
                    cleaned_hosts.add(normalized[1:-1])
        self.approved_hosts: frozenset[str] = frozenset(cleaned_hosts)
        self.timeout_seconds: float = float(timeout_seconds)
        self.max_redirects: int = int(max_redirects)
        self.max_response_bytes: int = int(max_response_bytes)
        self._transport: httpx.BaseTransport | None = transport

    def _resolve_and_validate_host(
        self, hostname: str, port: int
    ) -> tuple[str, ipaddress.IPv4Address | ipaddress.IPv6Address]:
        """
        Resolve hostname using socket.getaddrinfo and validate all returned IPs.

        Returns (ip_str, ip_obj) for the first valid IP address.
        Raises SafeFetchError if resolution fails or any IP is in a blocked range.
        Handles IPv6 zone identifiers (e.g. fe80::1%eth0 or fe80::1%25eth0) safely.
        """
        # If hostname contains a zone identifier (scoped IPv6 address), strip zone ID
        # and validate underlying address. Scoped addresses (e.g. fe80::/10 link-local)
        # must always fail closed.
        cleaned_host = hostname
        if "%" in cleaned_host:
            # e.g. fe80::1%eth0 or fe80::1%25eth0
            zone_parts = cleaned_host.split("%", 1)
            base_ip = zone_parts[0]
            try:
                ip_obj = ipaddress.ip_address(base_ip)
                if _is_ip_blocked(ip_obj):
                    raise SafeFetchError(
                        f"Scoped IP address '{hostname}' is in a blocked or non-global range"
                    )
            except ValueError as exc:
                raise SafeFetchError(f"Malformed scoped IP address '{hostname}': {exc}") from exc
            cleaned_host = base_ip

        # If hostname is an IP literal, reject immediately if blocked
        try:
            ip_obj = ipaddress.ip_address(cleaned_host)
            if _is_ip_blocked(ip_obj):
                raise SafeFetchError(f"IP address '{hostname}' is in a blocked or non-global range")
            return str(ip_obj), ip_obj
        except ValueError:
            pass  # Not an IP literal, proceed to DNS resolution

        try:
            addr_info = socket.getaddrinfo(
                hostname,
                port,
                family=socket.AF_UNSPEC,
                type=socket.SOCK_STREAM,
            )
        except (socket.gaierror, OSError) as exc:
            raise SafeFetchError(f"DNS resolution failed for host '{hostname}': {exc}") from exc

        if not addr_info:
            raise SafeFetchError(f"No DNS records returned for host '{hostname}'")

        # Check every resolved IP address
        valid_ips: list[tuple[str, ipaddress.IPv4Address | ipaddress.IPv6Address]] = []
        for entry in addr_info:
            sockaddr = entry[4]
            ip_str = sockaddr[0]
            try:
                ip_obj = ipaddress.ip_address(ip_str)
            except ValueError as exc:
                raise SafeFetchError(
                    f"Invalid resolved IP '{ip_str}' for host '{hostname}'"
                ) from exc

            if _is_ip_blocked(ip_obj):
                raise SafeFetchError(
                    f"Host '{hostname}' resolved to blocked/non-global IP '{ip_str}'"
                )
            valid_ips.append((ip_str, ip_obj))

        if not valid_ips:
            raise SafeFetchError(f"Host '{hostname}' has no usable global IP addresses")

        return valid_ips[0]

    def _validate_url_and_host(
        self, url: str
    ) -> tuple[str, str, int, tuple[str, ipaddress.IPv4Address | ipaddress.IPv6Address]]:
        """
        Validate URL scheme, host allowlist, and resolve IP.

        Returns (normalized_url, hostname, port, (resolved_ip_str, resolved_ip_obj)).
        """
        try:
            parsed = urlparse(url)
        except Exception as exc:
            raise SafeFetchError(f"Malformed URL '{url}': {exc}") from exc

        scheme = (parsed.scheme or "").lower()
        if scheme != "https":
            raise SafeFetchError(
                f"Invalid URL scheme '{scheme}': SafeFetchProxy only permits 'https'"
            )

        hostname = (parsed.hostname or "").lower()
        if not hostname:
            raise SafeFetchError("URL contains no hostname")

        # 11.2 Host allowlist check: exact normalized matching only
        # Prevents suffix spoofing such as 'approved.host.evil.com'
        if hostname not in self.approved_hosts:
            raise SafeFetchError(
                f"Host '{hostname}' is not in approved hosts list: {sorted(self.approved_hosts)}"
            )

        port = parsed.port or 443

        # 11.3 DNS pre-resolution & IP validation
        resolved = self._resolve_and_validate_host(hostname, port)
        return url, hostname, port, resolved

    def get(self, url: str, *, headers: dict[str, str] | None = None) -> SafeFetchResponse:
        """
        Perform a safe GET request.

        - Re-validates every redirect destination.
        - Streams and caps response bytes at max_response_bytes.
        - Filters Content-Type header.
        - Returns SafeFetchResponse on success.
        """
        return self._request("GET", url, headers=headers, allow_redirects=True)

    def post(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        data: dict[str, str] | str | bytes | None = None,
        json: Any = None,
    ) -> SafeFetchResponse:
        """
        Perform a safe POST request.

        - Enforces HTTPS-only, host allowlist, DNS pinning, and IP blocking.
        - Rejects redirects (never silently downgrades POST to GET).
        - Enforces a 1 MB request-body size limit.
        - Streams and caps response bytes at max_response_bytes.
        - Filters Content-Type header.
        """
        return self._request(
            "POST",
            url,
            headers=headers,
            data=data,
            json=json,
            allow_redirects=False,
        )

    def _validate_request_body_size(self, data: Any, json_payload: Any) -> None:
        """Enforce request body size limit without logging body contents."""
        if data is not None and json_payload is not None:
            raise SafeFetchError("Cannot specify both 'data' and 'json' in POST request")

        body_size = 0
        if data is not None:
            if isinstance(data, bytes):
                body_size = len(data)
            elif isinstance(data, str):
                body_size = len(data.encode("utf-8"))
            elif isinstance(data, dict):
                body_size = len(urlencode(data).encode("utf-8"))
            else:
                raise SafeFetchError(f"Unsupported request data type: {type(data).__name__}")
        elif json_payload is not None:
            try:
                body_size = len(json_module.dumps(json_payload).encode("utf-8"))
            except (TypeError, ValueError) as exc:
                raise SafeFetchError(f"Invalid JSON request payload: {exc}") from exc

        if body_size > _MAX_REQUEST_BODY_BYTES:
            raise SafeFetchError(
                f"Request body exceeded size limit of {_MAX_REQUEST_BODY_BYTES} bytes"
            )

    def _request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        data: Any = None,
        json: Any = None,
        allow_redirects: bool = True,
    ) -> SafeFetchResponse:
        """Execute a validated HTTP request with DNS pinning and response caps."""
        self._validate_request_body_size(data, json)

        current_url = url
        redirect_count = 0
        req_headers = dict(headers or {})

        while True:
            # 1. Validate scheme, host allowlist, DNS & IP
            _, hostname, port, (resolved_ip, _) = self._validate_url_and_host(current_url)

            # 2. Connect directly to pre-resolved IP, preserving Host & TLS SNI
            client_kwargs: dict[str, object] = {
                "timeout": httpx.Timeout(self.timeout_seconds),
                "follow_redirects": False,
                "verify": True,
            }
            if self._transport is not None:
                client_kwargs["transport"] = self._transport

            ip_for_url = f"[{resolved_ip}]" if ":" in resolved_ip else resolved_ip
            parsed_curr = urlparse(current_url)
            netloc_with_ip = f"{ip_for_url}:{port}" if port != 443 else ip_for_url
            safe_target_url = parsed_curr._replace(netloc=netloc_with_ip).geturl()

            active_headers = dict(req_headers)
            active_headers["Host"] = (
                f"{hostname}:{port}" if parsed_curr.port and parsed_curr.port != 443 else hostname
            )

            try:
                client_extensions = {"sni_hostname": hostname}

                with httpx.Client(**client_kwargs) as client:
                    build_kwargs: dict[str, Any] = {
                        "headers": active_headers,
                        "extensions": client_extensions,
                    }
                    if data is not None:
                        build_kwargs["data"] = data
                    if json is not None:
                        build_kwargs["json"] = json

                    request = client.build_request(method, safe_target_url, **build_kwargs)
                    response = client.send(request, stream=True)

                    if response.is_redirect:
                        if not allow_redirects:
                            response.close()
                            raise SafeFetchError(
                                f"Redirects are not permitted for {method} requests"
                            )

                        redirect_count += 1
                        if redirect_count > self.max_redirects:
                            response.close()
                            raise SafeFetchError(
                                f"Exceeded maximum redirect limit of {self.max_redirects}"
                            )

                        location = response.headers.get("Location")
                        response.close()
                        if not location:
                            raise SafeFetchError(
                                f"Redirect {response.status_code} received without Location header"
                            )

                        # Resolve relative redirect URLs against current_url
                        next_url = urljoin(current_url, location)

                        # Check HTTPS -> HTTP downgrade immediately
                        parsed_next = urlparse(next_url)
                        if parsed_next.scheme.lower() != "https":
                            raise SafeFetchError(
                                f"Redirect attempted HTTPS to HTTP downgrade: '{next_url}'"
                            )

                        current_url = next_url
                        continue

                    # Process non-redirect response
                    # 11.7 Content-Type filtering
                    raw_content_type = response.headers.get("Content-Type", "")
                    mime_type = raw_content_type.split(";")[0].strip().lower()
                    if mime_type not in _ALLOWED_CONTENT_TYPES:
                        response.close()
                        raise SafeFetchError(
                            f"Disallowed Content-Type '{raw_content_type}'. "
                            f"Accepted types: {sorted(_ALLOWED_CONTENT_TYPES)}"
                        )

                    # 11.6 Response size streaming enforcement
                    chunks: list[bytes] = []
                    total_bytes = 0
                    for chunk in response.iter_bytes():
                        total_bytes += len(chunk)
                        if total_bytes > self.max_response_bytes:
                            response.close()
                            limit_bytes = self.max_response_bytes
                            raise SafeFetchError(
                                f"Response body exceeded size limit of {limit_bytes} bytes"
                            )
                        chunks.append(chunk)

                    response.close()
                    body_bytes = b"".join(chunks)

                    # Decode response body using encoding from headers or UTF-8 fallback
                    encoding = response.encoding or "utf-8"
                    try:
                        body_text = body_bytes.decode(encoding, errors="replace")
                    except Exception:
                        body_text = body_bytes.decode("utf-8", errors="replace")

                    return SafeFetchResponse(
                        status_code=response.status_code,
                        content_type=raw_content_type,
                        body=body_text,
                    )

            except SafeFetchError:
                raise
            except httpx.TimeoutException as exc:
                raise SafeFetchError(f"Request to '{current_url}' timed out: {exc}") from exc
            except (httpx.RequestError, OSError) as exc:
                raise SafeFetchError(f"Network error fetching '{current_url}': {exc}") from exc
