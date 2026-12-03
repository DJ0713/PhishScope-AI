"""
OpenPhish Community Feed provider adapter.

Reads a locally cached plain-text feed (one URL per line) without performing
network downloads during analysis.
"""

from __future__ import annotations

import logging
from pathlib import Path

from agents.providers import ProviderResult
from detection.models import IndicatorSignal

logger = logging.getLogger(__name__)


def load_openphish_feed(feed_path: Path) -> frozenset[str]:
    """
    Load OpenPhish URLs from a local plain-text file into an immutable frozenset.

    Returns an empty frozenset if the file is missing, empty, or unreadable.
    """
    try:
        if not feed_path.is_file():
            return frozenset()
        urls = [
            line.strip()
            for line in feed_path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        return frozenset(urls)
    except OSError as exc:
        logger.warning("Failed to read OpenPhish feed at '%s': %s", feed_path, exc)
        return frozenset()


def query_openphish(
    urls: list[str],
    feed: frozenset[str] | None,
    *,
    enabled: bool = True,
) -> ProviderResult:
    """Check exact normalized submitted URLs against the local OpenPhish feed."""
    if not enabled:
        return ProviderResult(
            provider="openphish",
            status="skipped",
            detail="OpenPhish provider is disabled",
        )

    if not feed:
        return ProviderResult(
            provider="openphish",
            status="unavailable",
            detail="OpenPhish feed is missing, empty, or unreadable",
        )

    unique_urls = list(dict.fromkeys(u.strip() for u in urls if u and u.strip()))
    if not unique_urls:
        return ProviderResult(provider="openphish", status="skipped", detail="No URLs to check")

    signals: list[IndicatorSignal] = []
    for target_url in unique_urls:
        if target_url in feed:
            signals.append(
                IndicatorSignal(
                    id="openphish_match",
                    label="Confirmed OpenPhish phishing feed match",
                    weight=50,
                    evidence=f"OpenPhish community feed matched URL '{target_url}'",
                )
            )

    if signals:
        return ProviderResult(provider="openphish", status="matched", signals=signals)

    logger.info("No known threat match returned by OpenPhish")
    return ProviderResult(
        provider="openphish",
        status="no_match",
        detail="No known threat match returned by OpenPhish",
    )
