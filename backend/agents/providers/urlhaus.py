"""
URLhaus (abuse.ch) threat-intelligence provider adapter.

Endpoint: POST https://urlhaus-api.abuse.ch/v1/url/
"""

from __future__ import annotations

import json
import logging

from agents.providers import ProviderResult, sanitize_secret
from detection.models import IndicatorSignal
from detection.safe_fetch import SafeFetchError, SafeFetchProxy

logger = logging.getLogger(__name__)

URLHAUS_HOST = "urlhaus-api.abuse.ch"
URLHAUS_ENDPOINT = f"https://{URLHAUS_HOST}/v1/url/"


def query_urlhaus(
    urls: list[str],
    safe_fetch_proxy: SafeFetchProxy | None,
    auth_key: str = "",
) -> ProviderResult:
    """Query URLhaus for exact submitted URLs using SafeFetchProxy.post()."""
    if safe_fetch_proxy is None or URLHAUS_HOST not in safe_fetch_proxy.approved_hosts:
        return ProviderResult(
            provider="urlhaus",
            status="skipped",
            detail="URLhaus host not in approved SafeFetchProxy hosts",
        )

    unique_urls = list(dict.fromkeys(u for u in urls if u))
    if not unique_urls:
        return ProviderResult(provider="urlhaus", status="skipped", detail="No URLs to query")

    clean_key = auth_key.strip()
    headers: dict[str, str] = {}
    if clean_key:
        headers["Auth-Key"] = clean_key

    signals: list[IndicatorSignal] = []
    any_failed = False

    for target_url in unique_urls:
        try:
            response = safe_fetch_proxy.post(
                URLHAUS_ENDPOINT,
                headers=headers,
                data={"url": target_url},
            )
        except SafeFetchError as exc:
            safe_msg = sanitize_secret(str(exc), clean_key)
            logger.warning("URLhaus lookup failed: %s", safe_msg)
            any_failed = True
            signals.append(
                IndicatorSignal(
                    id="external_ti_lookup_failed",
                    label="External threat intelligence lookup failed",
                    weight=0,
                    evidence=f"URLhaus lookup failed: {safe_msg}",
                )
            )
            continue
        except Exception as exc:
            safe_msg = sanitize_secret(str(exc), clean_key)
            logger.warning("Unexpected error during URLhaus lookup: %s", safe_msg)
            any_failed = True
            signals.append(
                IndicatorSignal(
                    id="external_ti_lookup_failed",
                    label="External threat intelligence lookup failed",
                    weight=0,
                    evidence="URLhaus lookup failed due to an unexpected error",
                )
            )
            continue

        if response.status_code != 200:
            logger.warning("URLhaus returned HTTP status %d", response.status_code)
            any_failed = True
            signals.append(
                IndicatorSignal(
                    id="external_ti_lookup_failed",
                    label="External threat intelligence lookup failed",
                    weight=0,
                    evidence=f"URLhaus lookup failed with HTTP {response.status_code}",
                )
            )
            continue

        try:
            data = json.loads(response.body)
        except (json.JSONDecodeError, TypeError):
            logger.warning("URLhaus returned invalid JSON response")
            any_failed = True
            signals.append(
                IndicatorSignal(
                    id="external_ti_lookup_failed",
                    label="External threat intelligence lookup failed",
                    weight=0,
                    evidence="URLhaus returned invalid JSON response",
                )
            )
            continue

        if not isinstance(data, dict) or "query_status" not in data:
            logger.warning("URLhaus returned invalid response structure")
            any_failed = True
            signals.append(
                IndicatorSignal(
                    id="external_ti_lookup_failed",
                    label="External threat intelligence lookup failed",
                    weight=0,
                    evidence="URLhaus returned invalid response structure",
                )
            )
            continue

        query_status = str(data.get("query_status", "")).lower()
        if query_status == "no_results":
            logger.info("No known threat match returned by URLhaus")
            continue

        if query_status == "ok":
            threat = str(data.get("threat", "malware")).strip() or "malware"
            url_status = str(data.get("url_status", "unknown")).strip() or "unknown"
            ref = str(data.get("urlhaus_reference", "")).strip()
            ref_part = f" (ref: {ref})" if ref else ""
            signals.append(
                IndicatorSignal(
                    id="urlhaus_match",
                    label="Confirmed URLhaus malware URL match",
                    weight=50,
                    evidence=(
                        f"URLhaus matched URL '{target_url}' as '{threat}' "
                        f"(status: {url_status}){ref_part}"
                    ),
                )
            )
        else:
            logger.warning("URLhaus returned unexpected query_status: %s", query_status)
            any_failed = True
            signals.append(
                IndicatorSignal(
                    id="external_ti_lookup_failed",
                    label="External threat intelligence lookup failed",
                    weight=0,
                    evidence=f"URLhaus returned unexpected query_status '{query_status}'",
                )
            )

    if any(s.id == "urlhaus_match" for s in signals):
        return ProviderResult(provider="urlhaus", status="matched", signals=signals)
    if any_failed:
        return ProviderResult(provider="urlhaus", status="failed", signals=signals)
    return ProviderResult(
        provider="urlhaus",
        status="no_match",
        detail="No known threat match returned by URLhaus",
    )
