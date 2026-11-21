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

import logging
from typing import TYPE_CHECKING
from urllib.parse import quote

from agents.base import BaseAgent
from agents.context import InvestigationContext
from detection.models import IndicatorSignal, ParsedUrl
from detection.safe_fetch import SafeFetchError, SafeFetchProxy
from detection.url_analyzer import analyze_url
from detection.url_extractor import parse_url

if TYPE_CHECKING:
    pass

logger = logging.getLogger(__name__)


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
    ) -> None:
        self.tld_list: frozenset[str] = frozenset(tld_list)
        self.homoglyph_map: dict[str, str] = dict(homoglyph_map)
        self.safe_fetch_proxy: SafeFetchProxy | None = safe_fetch_proxy
        self.approved_ti_hosts: frozenset[str] = (
            frozenset(h.strip().lower() for h in approved_ti_hosts if h and h.strip())
            if approved_ti_hosts is not None
            else (safe_fetch_proxy.approved_hosts if safe_fetch_proxy else frozenset())
        )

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

        # 2. Optional external Threat Intelligence lookups
        if self.safe_fetch_proxy is not None and self.approved_ti_hosts:
            self._query_external_threat_intel(context, existing_signal_keys)

        return context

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
