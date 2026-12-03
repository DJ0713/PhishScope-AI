"""
PhishTank threat-intelligence provider adapter.

Endpoint: POST https://checkurl.phishtank.com/checkurl/
"""

from __future__ import annotations

import json
import logging

from agents.providers import ProviderResult, sanitize_secret
from detection.models import IndicatorSignal
from detection.safe_fetch import SafeFetchError, SafeFetchProxy

logger = logging.getLogger(__name__)

PHISHTANK_HOST = "checkurl.phishtank.com"
PHISHTANK_ENDPOINT = f"https://{PHISHTANK_HOST}/checkurl/"


def _is_valid_flag(val: object) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        return val.strip().lower() in ("y", "yes", "true", "1")
    return False


def query_phishtank(
    urls: list[str],
    safe_fetch_proxy: SafeFetchProxy | None,
    api_key: str = "",
) -> ProviderResult:
    """Query PhishTank for exact submitted URLs using SafeFetchProxy.post()."""
    if safe_fetch_proxy is None or PHISHTANK_HOST not in safe_fetch_proxy.approved_hosts:
        return ProviderResult(
            provider="phishtank",
            status="skipped",
            detail="PhishTank host not in approved SafeFetchProxy hosts",
        )

    unique_urls = list(dict.fromkeys(u for u in urls if u))
    if not unique_urls:
        return ProviderResult(provider="phishtank", status="skipped", detail="No URLs to query")

    clean_key = api_key.strip()
    headers = {"User-Agent": "phishtank/phishscope-ai"}

    signals: list[IndicatorSignal] = []
    any_failed = False

    for target_url in unique_urls:
        form_data: dict[str, str] = {"url": target_url, "format": "json"}
        if clean_key:
            form_data["app_key"] = clean_key

        try:
            response = safe_fetch_proxy.post(
                PHISHTANK_ENDPOINT,
                headers=headers,
                data=form_data,
            )
        except SafeFetchError as exc:
            safe_msg = sanitize_secret(str(exc), clean_key)
            logger.warning("PhishTank lookup failed: %s", safe_msg)
            any_failed = True
            signals.append(
                IndicatorSignal(
                    id="external_ti_lookup_failed",
                    label="External threat intelligence lookup failed",
                    weight=0,
                    evidence=f"PhishTank lookup failed: {safe_msg}",
                )
            )
            continue
        except Exception as exc:
            safe_msg = sanitize_secret(str(exc), clean_key)
            logger.warning("Unexpected error during PhishTank lookup: %s", safe_msg)
            any_failed = True
            signals.append(
                IndicatorSignal(
                    id="external_ti_lookup_failed",
                    label="External threat intelligence lookup failed",
                    weight=0,
                    evidence="PhishTank lookup failed due to an unexpected error",
                )
            )
            continue

        if response.status_code != 200:
            logger.warning("PhishTank returned HTTP status %d", response.status_code)
            any_failed = True
            signals.append(
                IndicatorSignal(
                    id="external_ti_lookup_failed",
                    label="External threat intelligence lookup failed",
                    weight=0,
                    evidence=f"PhishTank lookup failed with HTTP {response.status_code}",
                )
            )
            continue

        try:
            data = json.loads(response.body)
        except (json.JSONDecodeError, TypeError):
            logger.warning("PhishTank returned invalid JSON response")
            any_failed = True
            signals.append(
                IndicatorSignal(
                    id="external_ti_lookup_failed",
                    label="External threat intelligence lookup failed",
                    weight=0,
                    evidence="PhishTank returned invalid JSON response",
                )
            )
            continue

        if not isinstance(data, dict) or not isinstance(data.get("results"), dict):
            logger.warning("PhishTank returned invalid response structure")
            any_failed = True
            signals.append(
                IndicatorSignal(
                    id="external_ti_lookup_failed",
                    label="External threat intelligence lookup failed",
                    weight=0,
                    evidence="PhishTank returned invalid response structure",
                )
            )
            continue

        results = data["results"]
        in_db = bool(results.get("in_database", False))
        is_valid = _is_valid_flag(results.get("valid", False))

        if in_db and is_valid:
            phish_id = str(results.get("phish_id", "")).strip()
            detail_page = str(results.get("phish_detail_page", "")).strip()
            ref_info = f" (phish_id: {phish_id})" if phish_id else ""
            if detail_page:
                ref_info += f" [{detail_page}]"
            signals.append(
                IndicatorSignal(
                    id="phishtank_match",
                    label="Confirmed PhishTank phishing URL match",
                    weight=50,
                    evidence=f"PhishTank confirmed active phishing URL '{target_url}'{ref_info}",
                )
            )
        else:
            logger.info("No known threat match returned by PhishTank")

    if any(s.id == "phishtank_match" for s in signals):
        return ProviderResult(provider="phishtank", status="matched", signals=signals)
    if any_failed:
        return ProviderResult(provider="phishtank", status="failed", signals=signals)
    return ProviderResult(
        provider="phishtank",
        status="no_match",
        detail="No known threat match returned by PhishTank",
    )
