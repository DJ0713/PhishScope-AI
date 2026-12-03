"""
Threat-intelligence provider adapters for PhishScope AI.

Each provider operates independently, uses SafeFetchProxy for outbound requests,
and returns a normalized ProviderResult.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal
from urllib.parse import quote

from detection.models import IndicatorSignal

ProviderStatus = Literal["matched", "no_match", "skipped", "failed", "unavailable"]


@dataclass(frozen=True)
class ProviderResult:
    """Normalized result returned by a threat-intelligence provider adapter."""

    provider: str
    status: ProviderStatus
    signals: list[IndicatorSignal] = field(default_factory=list)
    detail: str = ""


def sanitize_secret(text: str, secret: str) -> str:
    """Redact a secret (raw or URL-encoded) from logs, exceptions, or evidence."""
    if not secret:
        return text
    sanitized = text.replace(secret, "[REDACTED]")
    encoded = quote(secret, safe="")
    if encoded and encoded in sanitized:
        sanitized = sanitized.replace(encoded, "[REDACTED]")
    return sanitized


from agents.providers.openphish import load_openphish_feed, query_openphish  # noqa: E402
from agents.providers.phishtank import query_phishtank  # noqa: E402
from agents.providers.urlhaus import query_urlhaus  # noqa: E402

__all__ = [
    "ProviderResult",
    "ProviderStatus",
    "load_openphish_feed",
    "query_openphish",
    "query_phishtank",
    "query_urlhaus",
    "sanitize_secret",
]
