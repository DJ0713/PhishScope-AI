"""
URL structural signal analysis.

Pure function: takes a ParsedUrl and returns a list of IndicatorSignal
instances based on structural flags. No I/O, no global state, deterministic.
"""

from detection.models import IndicatorSignal, ParsedUrl


def analyze_url(parsed: ParsedUrl) -> list[IndicatorSignal]:
    """Inspect structural flags on a ParsedUrl and return matching signals.

    Args:
        parsed: A fully-parsed URL dataclass produced by url_extractor.parse_url().

    Returns:
        A list of IndicatorSignal instances, one per detected structural risk.
        Returns an empty list when no flags are set.
    """
    signals: list[IndicatorSignal] = []

    # 8.2 — HTTP scheme (weight 5)
    if parsed.scheme == "http":
        signals.append(
            IndicatorSignal(
                id="http_scheme",
                label="Insecure HTTP scheme",
                weight=5,
                evidence=f"URL uses insecure scheme '{parsed.scheme}': {parsed.raw}",
            )
        )

    # 8.3 — Excessive subdomains (weight 10)
    if parsed.subdomain_count > 4:
        signals.append(
            IndicatorSignal(
                id="excessive_subdomains",
                label="Excessive subdomain depth",
                weight=10,
                evidence=(
                    f"Host '{parsed.full_host}' has {parsed.subdomain_count} subdomains "
                    f"(threshold: 4)"
                ),
            )
        )

    # 8.4 — Homoglyph in domain (weight 30)
    if parsed.has_homoglyph:
        signals.append(
            IndicatorSignal(
                id="homoglyph_domain",
                label="Homoglyph characters in domain",
                weight=30,
                evidence=(
                    f"Registrable domain '{parsed.registrable_domain}' contains "
                    "visually deceptive Unicode characters"
                ),
            )
        )

    # 8.5 — High-risk TLD (weight 20)
    if parsed.has_high_risk_tld:
        signals.append(
            IndicatorSignal(
                id="high_risk_tld",
                label="High-risk top-level domain",
                weight=20,
                evidence=f"Domain '{parsed.registrable_domain}' uses a high-risk TLD",
            )
        )

    # 8.6 — IP literal in host (weight 25)
    if parsed.has_ip_literal:
        signals.append(
            IndicatorSignal(
                id="ip_literal_url",
                label="IP address literal used as host",
                weight=25,
                evidence=f"URL host is a raw IP address: '{parsed.full_host}'",
            )
        )

    # 8.7 — URL-encoded characters in domain (weight 15)
    if parsed.has_encoded_domain:
        signals.append(
            IndicatorSignal(
                id="encoded_domain_chars",
                label="URL-encoded characters in domain",
                weight=15,
                evidence=(f"Domain host '{parsed.full_host}' contains percent-encoded characters"),
            )
        )

    return signals
