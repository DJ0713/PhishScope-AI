"""
Evidence Analyst Agent.

First agent in the PhishScope AI multi-agent investigation pipeline:
- Extracts structured email fields via `email_parser.parse_email()`.
- Extracts raw URL strings via `url_extractor.extract_urls()`.
- Collects indicators of compromise (IOCs) from extracted fields.
- For URL submissions, records the raw URL and extracts IOCs without live network access.
- Strictly does NOT call `url_extractor.parse_url()` (which belongs to ThreatIntelAgent).
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

from agents.base import BaseAgent
from agents.context import InvestigationContext
from detection.email_parser import parse_email
from detection.models import Ioc

# Regexes for basic IP identification from hostnames (no network / no parsing)
_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
)
_IPV6_RE = re.compile(
    r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b"
    r"|::(?:[0-9a-fA-F]{1,4}:)*[0-9a-fA-F]{1,4}"
    r"|(?:[0-9a-fA-F]{1,4}:)*[0-9a-fA-F]{1,4}::"
)


class EvidenceAnalyst(BaseAgent):
    """
    Evidence Analyst agent responsible for static extraction and IOC structuring.

    Pure function agent: no side effects, no live network calls, deterministic.
    """

    name: str = "EvidenceAnalyst"

    def run(self, context: InvestigationContext) -> InvestigationContext:
        """
        Extract indicators and populate raw_urls, extracted_email, and iocs.

        Args:
            context: Current investigation context containing request.

        Returns:
            Updated investigation context with extracted evidence.
        """
        req = context.request

        # 1. Email submission mode
        if req.raw_email:
            extracted = parse_email(req.raw_email)
            context.extracted_email = extracted

            # Populate raw_urls from email body / HTML (preserving existing entries if any)
            existing_urls = set(context.raw_urls)
            for url in extracted.urls:
                if url not in existing_urls:
                    context.raw_urls.append(url)
                    existing_urls.add(url)

            # Populate IOCs
            existing_iocs: set[tuple[str, str]] = {(ioc.type, ioc.value) for ioc in context.iocs}

            # URLs
            for url in context.raw_urls:
                key = ("url", url)
                if key not in existing_iocs:
                    context.iocs.append(Ioc(type="url", value=url))
                    existing_iocs.add(key)

            # Domains
            for domain in extracted.domains:
                key = ("domain", domain)
                if key not in existing_iocs:
                    context.iocs.append(Ioc(type="domain", value=domain))
                    existing_iocs.add(key)

            # IP addresses
            for ip in extracted.ip_addresses:
                key = ("ip_address", ip)
                if key not in existing_iocs:
                    context.iocs.append(Ioc(type="ip_address", value=ip))
                    existing_iocs.add(key)

            # Email addresses
            for email_addr in extracted.email_addresses:
                key = ("email_address", email_addr)
                if key not in existing_iocs:
                    context.iocs.append(Ioc(type="email_address", value=email_addr))
                    existing_iocs.add(key)

        # 2. URL submission mode
        elif req.url:
            submitted_url = req.url.strip()
            if submitted_url:
                # Add to raw_urls if not already present
                if submitted_url not in context.raw_urls:
                    context.raw_urls.append(submitted_url)

                existing_iocs = {(ioc.type, ioc.value) for ioc in context.iocs}

                # URL IOC
                url_key = ("url", submitted_url)
                if url_key not in existing_iocs:
                    context.iocs.append(Ioc(type="url", value=submitted_url))
                    existing_iocs.add(url_key)

                # Extract host/domain from submitted URL (safe static parse, no parse_url call)
                try:
                    parsed = urlparse(submitted_url)
                    bare_netloc = parsed.netloc
                    host = (
                        bare_netloc.split(":")[0].lower()
                        if ":" in bare_netloc
                        else bare_netloc.lower()
                    )
                    if host:
                        if _IPV4_RE.match(host) or _IPV6_RE.match(host):
                            ip_key = ("ip_address", host)
                            if ip_key not in existing_iocs:
                                context.iocs.append(Ioc(type="ip_address", value=host))
                                existing_iocs.add(ip_key)
                        else:
                            domain_key = ("domain", host)
                            if domain_key not in existing_iocs:
                                context.iocs.append(Ioc(type="domain", value=host))
                                existing_iocs.add(domain_key)
                except Exception:
                    pass

        return context
