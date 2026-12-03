"""
Threat Intelligence Agent.

Second agent in the PhishScope AI multi-agent investigation pipeline:
- Receives raw URLs populated by EvidenceAnalyst.
- Uses local reference data (high-risk TLD list and Unicode homoglyph map) to parse
  and populate `context.parsed_urls`.
- Emits structural IndicatorSignals (high-risk TLD, homoglyph domain, IP literal,
  excessive subdomains, encoded domain chars, insecure HTTP scheme).
- When configured with a `SafeFetchProxy` and approved destinations, performs safe
  external lookups using ONLY extracted indicator values as query parameters.
- Fails closed and degrades gracefully if external queries fail or raise `SafeFetchError`,
  recording failure without aborting the investigation or inventing speculative threats.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import quote, urlencode

from agents.base import BaseAgent
from agents.context import InvestigationContext
from agents.providers import (
    load_openphish_feed,
    query_openphish,
    query_phishtank,
    query_urlhaus,
)
from agents.providers.phishtank import PHISHTANK_HOST
from agents.providers.urlhaus import URLHAUS_HOST
from detection.models import IndicatorSignal, ParsedUrl
from detection.safe_fetch import SafeFetchError, SafeFetchProxy
from detection.url_analyzer import analyze_url
from detection.url_extractor import parse_url

if TYPE_CHECKING:
    pass

logger = logging.getLogger(__name__)

_GSB_HOST = "safebrowsing.googleapis.com"
_GSB_ENDPOINT = f"https://{_GSB_HOST}/v5/urls:search"
_GSB_BATCH_SIZE = 50


def _sanitize_key(text: str, api_key: str) -> str:
    """Redact the API key (raw or URL-encoded) from any log or evidence string."""
    if not api_key:
        return text
    sanitized = text.replace(api_key, "[REDACTED]")
    encoded_key = quote(api_key, safe="")
    if encoded_key and encoded_key in sanitized:
        sanitized = sanitized.replace(encoded_key, "[REDACTED]")
    return sanitized


class ThreatIntelAgent(BaseAgent):
    """
    Threat Intelligence Agent responsible for local enrichment and external TI queries.

    Performs:
    1. Structural URL parsing using injected `tld_list` and `homoglyph_map`.
    2. IndicatorSignal emission via `detection.url_analyzer.analyze_url`.
    3. Optional external threat intelligence lookups via injected `SafeFetchProxy`.
    """

    name: str = "ThreatIntelAgent"

    def __init__(
        self,
        tld_list: frozenset[str],
        homoglyph_map: dict[str, str],
        safe_fetch_proxy: SafeFetchProxy | None = None,
        approved_ti_hosts: frozenset[str] | set[str] | list[str] | None = None,
        google_safe_browsing_api_key: str = "",
        urlhaus_auth_key: str = "",
        phishtank_api_key: str = "",
        openphish_enabled: bool = True,
        openphish_feed_path: Path | None = None,
        openphish_feed: frozenset[str] | None = None,
    ) -> None:
        self.tld_list: frozenset[str] = frozenset(tld_list)
        self.homoglyph_map: dict[str, str] = dict(homoglyph_map)
        self.safe_fetch_proxy: SafeFetchProxy | None = safe_fetch_proxy
        self.approved_ti_hosts: frozenset[str] = (
            frozenset(h.strip().lower() for h in approved_ti_hosts if h and h.strip())
            if approved_ti_hosts is not None
            else (safe_fetch_proxy.approved_hosts if safe_fetch_proxy else frozenset())
        )
        self.google_safe_browsing_api_key: str = google_safe_browsing_api_key.strip()
        self.urlhaus_auth_key: str = urlhaus_auth_key.strip()
        self.phishtank_api_key: str = phishtank_api_key.strip()
        self.openphish_enabled: bool = openphish_enabled
        if openphish_feed is not None:
            self.openphish_feed: frozenset[str] | None = openphish_feed
        elif openphish_enabled and openphish_feed_path is not None:
            self.openphish_feed = load_openphish_feed(openphish_feed_path)
        else:
            self.openphish_feed = None

    def run(self, context: InvestigationContext) -> InvestigationContext:
        """
        Enrich context with parsed URLs, structural signals, and optional TI lookups.

        Args:
            context: Current investigation context containing raw_urls and iocs.

        Returns:
            Updated investigation context with parsed_urls and signals.
        """
        existing_parsed_raws = {p.raw for p in context.parsed_urls}
        existing_signal_keys = {(s.id, s.evidence) for s in context.signals}

        # 1. Parse all raw URLs into ParsedUrl objects and emit structural signals
        for raw_url in context.raw_urls:
            # Parse if not already parsed
            parsed: ParsedUrl
            if raw_url not in existing_parsed_raws:
                parsed = parse_url(raw_url, self.tld_list, self.homoglyph_map)
                context.parsed_urls.append(parsed)
                existing_parsed_raws.add(raw_url)
            else:
                parsed = next(p for p in context.parsed_urls if p.raw == raw_url)

            # Analyze structural flags for the parsed URL
            for sig in analyze_url(parsed):
                sig_key = (sig.id, sig.evidence)
                if sig_key not in existing_signal_keys:
                    context.signals.append(sig)
                    existing_signal_keys.add(sig_key)

        # 2. Optional Google Safe Browsing API v5 lookup
        if (
            self.safe_fetch_proxy is not None
            and self.google_safe_browsing_api_key
            and _GSB_HOST in self.safe_fetch_proxy.approved_hosts
        ):
            self._query_google_safe_browsing(context, existing_signal_keys)

        # 3. Optional URLhaus lookup
        if (
            self.safe_fetch_proxy is not None
            and URLHAUS_HOST in self.safe_fetch_proxy.approved_hosts
        ):
            uh_res = query_urlhaus(
                context.raw_urls,
                self.safe_fetch_proxy,
                auth_key=self.urlhaus_auth_key,
            )
            self._append_provider_signals(context, uh_res.signals, existing_signal_keys)

        # 4. Optional PhishTank lookup
        if (
            self.safe_fetch_proxy is not None
            and PHISHTANK_HOST in self.safe_fetch_proxy.approved_hosts
        ):
            pt_res = query_phishtank(
                context.raw_urls,
                self.safe_fetch_proxy,
                api_key=self.phishtank_api_key,
            )
            self._append_provider_signals(context, pt_res.signals, existing_signal_keys)

        # 5. Optional OpenPhish local feed lookup
        if self.openphish_enabled and self.openphish_feed is not None:
            op_res = query_openphish(
                context.raw_urls,
                self.openphish_feed,
                enabled=self.openphish_enabled,
            )
            self._append_provider_signals(context, op_res.signals, existing_signal_keys)

        # 6. Optional generic external Threat Intelligence lookups (non-dedicated hosts)
        other_ti_hosts = self.approved_ti_hosts - {_GSB_HOST, URLHAUS_HOST, PHISHTANK_HOST}
        if self.safe_fetch_proxy is not None and other_ti_hosts:
            self._query_external_threat_intel(context, existing_signal_keys)

        return context

    def _append_provider_signals(
        self,
        context: InvestigationContext,
        signals: list[IndicatorSignal],
        existing_signal_keys: set[tuple[str, str]],
    ) -> None:
        for sig in signals:
            sig_key = (sig.id, sig.evidence)
            if sig_key not in existing_signal_keys:
                context.signals.append(sig)
                existing_signal_keys.add(sig_key)

    def _record_ti_failure(
        self,
        context: InvestigationContext,
        existing_signal_keys: set[tuple[str, str]],
        evidence: str,
    ) -> None:
        fail_sig = IndicatorSignal(
            id="external_ti_lookup_failed",
            label="External threat intelligence lookup failed",
            weight=0,
            evidence=evidence,
        )
        sig_key = (fail_sig.id, fail_sig.evidence)
        if sig_key not in existing_signal_keys:
            context.signals.append(fail_sig)
            existing_signal_keys.add(sig_key)

    def _query_google_safe_browsing(
        self,
        context: InvestigationContext,
        existing_signal_keys: set[tuple[str, str]],
    ) -> None:
        """
        Query Google Safe Browsing API v5 (GET /v5/urls:search) for exact URLs.

        Batches URLs into groups of at most 50. Never visits submitted URLs directly
        and never exposes the API key in logs, signals, or exceptions.
        """
        assert self.safe_fetch_proxy is not None

        unique_urls: list[str] = list(dict.fromkeys(u for u in context.raw_urls if u))
        if not unique_urls:
            return

        for i in range(0, len(unique_urls), _GSB_BATCH_SIZE):
            batch = unique_urls[i : i + _GSB_BATCH_SIZE]
            params = [("key", self.google_safe_browsing_api_key)] + [("urls", u) for u in batch]
            lookup_url = f"{_GSB_ENDPOINT}?{urlencode(params)}"

            try:
                response = self.safe_fetch_proxy.get(lookup_url)
            except SafeFetchError as exc:
                safe_msg = _sanitize_key(str(exc), self.google_safe_browsing_api_key)
                logger.warning("Google Safe Browsing lookup failed: %s", safe_msg)
                self._record_ti_failure(
                    context,
                    existing_signal_keys,
                    f"Google Safe Browsing lookup failed: {safe_msg}",
                )
                continue
            except Exception as exc:
                safe_msg = _sanitize_key(str(exc), self.google_safe_browsing_api_key)
                logger.warning("Unexpected error during Google Safe Browsing lookup: %s", safe_msg)
                self._record_ti_failure(
                    context,
                    existing_signal_keys,
                    "Google Safe Browsing lookup failed due to an unexpected error",
                )
                continue

            if response.status_code != 200:
                logger.warning(
                    "Google Safe Browsing returned HTTP status %d",
                    response.status_code,
                )
                self._record_ti_failure(
                    context,
                    existing_signal_keys,
                    f"Google Safe Browsing lookup failed with HTTP {response.status_code}",
                )
                continue

            try:
                data = json.loads(response.body)
            except (json.JSONDecodeError, TypeError):
                logger.warning("Google Safe Browsing returned invalid JSON response")
                self._record_ti_failure(
                    context,
                    existing_signal_keys,
                    "Google Safe Browsing returned invalid JSON response",
                )
                continue

            if not isinstance(data, dict):
                logger.warning("Google Safe Browsing returned non-object JSON response")
                self._record_ti_failure(
                    context,
                    existing_signal_keys,
                    "Google Safe Browsing returned invalid response structure",
                )
                continue

            threats = data.get("threats", [])
            if not isinstance(threats, list):
                logger.warning("Google Safe Browsing 'threats' field is not a list")
                self._record_ti_failure(
                    context,
                    existing_signal_keys,
                    "Google Safe Browsing returned invalid response structure",
                )
                continue

            if not threats:
                logger.info("No known threat match returned by Google Safe Browsing")
                continue

            for threat in threats:
                if not isinstance(threat, dict):
                    continue
                matched_url = str(threat.get("url", "")).strip() or batch[0]
                threat_types = threat.get("threatTypes", [])
                if isinstance(threat_types, list) and threat_types:
                    categories = ", ".join(str(t) for t in threat_types)
                else:
                    categories = "UNKNOWN"

                sig = IndicatorSignal(
                    id="google_safe_browsing_match",
                    label="Confirmed Google Safe Browsing threat match",
                    weight=50,
                    evidence=(
                        f"Google Safe Browsing matched URL '{matched_url}' "
                        f"for threat categories: {categories}"
                    ),
                )
                sig_key = (sig.id, sig.evidence)
                if sig_key not in existing_signal_keys:
                    context.signals.append(sig)
                    existing_signal_keys.add(sig_key)

    def _query_external_threat_intel(
        self,
        context: InvestigationContext,
        existing_signal_keys: set[tuple[str, str]],
    ) -> None:
        """
        Query approved external threat intelligence service using SafeFetchProxy.

        Enforces:
        - Outbound requests only to destinations in self.approved_ti_hosts.
        - Indicator value is strictly the only query parameter; never user-submitted raw URLs.
        - SafeFetchError or API errors are logged at WARNING and do not crash the pipeline.
        - Absence of intelligence is recorded as neutral, never speculative maliciousness.
        """
        assert self.safe_fetch_proxy is not None

        # Choose the first approved host for TI lookups
        approved_host = sorted(self.approved_ti_hosts)[0]

        # Query for extracted domain/IP IOCs (or registrable domains from parsed_urls)
        indicators_to_check: list[str] = []
        for ioc in context.iocs:
            if ioc.type in ("domain", "ip_address") and ioc.value not in indicators_to_check:
                indicators_to_check.append(ioc.value)

        for indicator in indicators_to_check:
            # Construct hardcoded URL to approved destination with indicator query param
            query_param = quote(indicator)
            lookup_url = f"https://{approved_host}/v1/indicator?query={query_param}"

            try:
                response = self.safe_fetch_proxy.get(lookup_url)
                if response.status_code == 200:
                    # In a full threat intelligence integration, the response body would be
                    # parsed for verified malicious indicators.
                    # As per spec, absent or non-malicious responses are treated neutrally.
                    pass
                else:
                    logger.warning(
                        "External threat intelligence returned status %d for query",
                        response.status_code,
                    )
            except SafeFetchError as exc:
                logger.warning("External threat intelligence lookup failed: %s", exc)
                fail_sig = IndicatorSignal(
                    id="external_ti_lookup_failed",
                    label="External threat intelligence lookup failed",
                    weight=0,
                    evidence=f"external intelligence lookup failed for indicator '{indicator}'",
                )
                sig_key = (fail_sig.id, fail_sig.evidence)
                if sig_key not in existing_signal_keys:
                    context.signals.append(fail_sig)
                    existing_signal_keys.add(sig_key)
            except Exception as exc:
                logger.warning("Unexpected error during threat intelligence lookup: %s", exc)
