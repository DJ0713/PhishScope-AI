"""
URL structural signal analysis.

Pure function: takes a ParsedUrl and returns a list of IndicatorSignal
instances based on structural flags. No I/O, no global state, deterministic.
"""

from __future__ import annotations

import re
from urllib.parse import parse_qsl, unquote

from detection.models import IndicatorSignal, ParsedUrl

# ── Multi-part TLD suffixes for accurate registrable domain extraction ──────
_MULTI_PART_TLDS: frozenset[str] = frozenset(
    {
        "co.uk",
        "org.uk",
        "gov.uk",
        "ac.uk",
        "com.au",
        "net.au",
        "org.au",
        "edu.au",
        "gov.au",
        "co.nz",
        "net.nz",
        "org.nz",
        "co.jp",
        "ne.jp",
        "or.jp",
        "co.kr",
        "ne.kr",
        "re.kr",
        "com.br",
        "net.br",
        "org.br",
        "com.mx",
        "org.mx",
        "co.za",
        "org.za",
        "com.sg",
        "edu.sg",
        "gov.sg",
        "com.tr",
        "org.tr",
        "edu.tr",
        "com.ar",
        "org.ar",
        "com.pl",
        "com.ru",
        "net.ru",
        "org.ru",
    }
)

# ── High-value brands mapped to their authorized registrable domains ─────────
# Brand keyword (alphanumeric boundary) -> authorized registrable domain
_BRAND_LEGITIMATE_DOMAINS: dict[str, str] = {
    "paypal": "paypal.com",
    "microsoft": "microsoft.com",
    "apple": "apple.com",
    "google": "google.com",
    "amazon": "amazon.com",
    "netflix": "netflix.com",
    "chase": "chase.com",
    "wellsfargo": "wellsfargo.com",
    "bankofamerica": "bankofamerica.com",
    "office365": "office.com",
    "docusign": "docusign.com",
    "facebook": "facebook.com",
    "instagram": "instagram.com",
    "whatsapp": "whatsapp.com",
    "adobe": "adobe.com",
}

# ── Dangerous executable/script file extensions ─────────────────────────────
_DANGEROUS_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".exe",
        ".scr",
        ".vbs",
        ".bat",
        ".ps1",
        ".msi",
        ".hta",
        ".iso",
        ".img",
        ".vbe",
        ".cmd",
        ".jar",
    }
)

# ── Credential-harvesting boundary-aware path pattern ────────────────────────
# Matches sensitive authentication actions as distinct segments or endpoints
_CREDENTIAL_PATH_PATTERN = re.compile(
    r"""
    (?:^|/)
    (?:login|signin|sign-in|log-in|webscr|authenticate|auth/verify|
       account-verification|verify-account|password-reset|reset-password|
       update-billing|secure-banking)
    (?:\.(?:php|html|htm|aspx|asp|jsp))?
    (?:/|$)
    """,
    re.VERBOSE | re.IGNORECASE,
)

# ── Open-redirect query parameters ──────────────────────────────────────────
_REDIRECT_PARAMS: frozenset[str] = frozenset(
    {
        "url",
        "redirect",
        "redirect_url",
        "redirect_uri",
        "return",
        "return_url",
        "dest",
        "destination",
        "target",
        "next",
        "goto",
        "out",
        "view",
    }
)

# ── Obfuscation patterns ───────────────────────────────────────────────────
_DOUBLE_ENCODING_PATTERN = re.compile(r"%25[0-9a-fA-F]{2}")
_PERCENT_ENCODING_PATTERN = re.compile(r"%[0-9a-fA-F]{2}")


def _get_registrable_domain(full_host: str) -> str:
    """
    Extract the effective registrable domain from full_host, accounting for
    multi-part TLDs (e.g., co.uk).
    """
    bare = full_host.split(":")[0].strip().lower()
    if bare.startswith("[") and bare.endswith("]"):
        return bare  # IPv6
    labels = bare.split(".")
    if len(labels) <= 2:
        return bare

    # Check 2-part TLD (e.g. co.uk)
    two_part = f"{labels[-2]}.{labels[-1]}"
    if two_part in _MULTI_PART_TLDS and len(labels) >= 3:
        return f"{labels[-3]}.{two_part}"

    return f"{labels[-2]}.{labels[-1]}"


def analyze_url(parsed: ParsedUrl) -> list[IndicatorSignal]:
    """Inspect structural flags and path/query attributes on a ParsedUrl.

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

    # ─────────────────────────────────────────────────────────────────────────
    # New Evidence-Based Detection Rules
    # ─────────────────────────────────────────────────────────────────────────

    raw_path = parsed.path or ""
    raw_query = parsed.query or ""
    effective_reg_domain = _get_registrable_domain(parsed.full_host)

    # 1. brand_impersonation_domain (weight 20)
    # Check if a known brand keyword appears in subdomains or path, but the
    # registrable domain is NOT the authorized legitimate domain for that brand.
    host_labels = parsed.full_host.split(":")[0].strip().lower().split(".")
    subdomain_labels = host_labels[:-2] if len(host_labels) > 2 else []
    subdomain_str = ".".join(subdomain_labels)

    for brand_key, legitimate_domain in _BRAND_LEGITIMATE_DOMAINS.items():
        # Only evaluate if the current domain is NOT the authorized legitimate domain
        if effective_reg_domain == legitimate_domain or effective_reg_domain.endswith(
            f".{legitimate_domain}"
        ):
            continue

        # Check for brand impersonation in subdomain (e.g., paypal.com.verify.net)
        brand_in_subdomain = re.search(rf"\b{re.escape(brand_key)}\b", subdomain_str)
        # Check for brand impersonation in path segments (e.g., /paypal/login)
        brand_in_path = re.search(rf"/(?:{re.escape(brand_key)})(?:/|$)", raw_path, re.IGNORECASE)

        if brand_in_subdomain or brand_in_path:
            location = "subdomain" if brand_in_subdomain else "path"
            signals.append(
                IndicatorSignal(
                    id="brand_impersonation_domain",
                    label="Brand impersonation on untrusted domain",
                    weight=20,
                    evidence=(
                        f"Target brand '{brand_key}' appears in {location} of untrusted domain "
                        f"'{effective_reg_domain}' (expected '{legitimate_domain}')"
                    ),
                )
            )
            break  # Emit once per URL

    # 2. credential_path_lure (weight 15)
    # Context-aware: only flag credential harvesting paths on non-standard / untrusted endpoints.
    # Exclude well-known authorized domains (like github.com or official brand domains)
    is_known_auth_provider = any(
        effective_reg_domain == leg or effective_reg_domain.endswith(f".{leg}")
        for leg in list(_BRAND_LEGITIMATE_DOMAINS.values()) + ["github.com", "gitlab.com"]
    )

    if not is_known_auth_provider:
        # Check boundary-aware path for credential harvesting actions
        path_match = _CREDENTIAL_PATH_PATTERN.search(raw_path)
        if path_match:
            matched_segment = path_match.group(0).strip("/")
            signals.append(
                IndicatorSignal(
                    id="credential_path_lure",
                    label="Suspicious credential harvesting path",
                    weight=15,
                    evidence=(
                        f"Path on untrusted domain '{effective_reg_domain}' contains "
                        f"credential-harvesting action segment '{matched_segment}'"
                    ),
                )
            )

    # 3. dangerous_download_path (weight 20)
    # Detects direct downloads of high-risk executable or script extensions
    path_lower = raw_path.lower()
    # Check if the terminal filename in the path has a dangerous extension
    last_slash = path_lower.rfind("/")
    terminal_segment = path_lower[last_slash + 1 :] if last_slash != -1 else path_lower
    # Strip any matrix parameters or trailing characters
    clean_terminal = terminal_segment.split(";")[0].split("?")[0]

    for ext in _DANGEROUS_EXTENSIONS:
        if clean_terminal.endswith(ext):
            signals.append(
                IndicatorSignal(
                    id="dangerous_download_path",
                    label="Direct executable or dangerous payload download",
                    weight=20,
                    evidence=(
                        f"URL path targets executable/script payload with '{ext}' extension: "
                        f"'{terminal_segment}'"
                    ),
                )
            )
            break

    # 4. obfuscated_url_path (weight 15)
    # Detects double URL encoding, null bytes, or excessive percent-encoding in path/query
    has_double_encoding = bool(_DOUBLE_ENCODING_PATTERN.search(raw_path + raw_query))
    has_null_byte = "%00" in (raw_path + raw_query).lower() or "\x00" in (raw_path + raw_query)
    # Count percent-encoded tokens in path
    percent_count = len(_PERCENT_ENCODING_PATTERN.findall(raw_path))

    if has_double_encoding or has_null_byte or percent_count >= 4:
        obfuscation_reasons = []
        if has_double_encoding:
            obfuscation_reasons.append("double URL encoding (%25xx)")
        if has_null_byte:
            obfuscation_reasons.append("null-byte injection (%00)")
        if percent_count >= 4:
            obfuscation_reasons.append(f"excessive percent-encoding ({percent_count} tokens)")

        signals.append(
            IndicatorSignal(
                id="obfuscated_url_path",
                label="Obfuscated or evasion URL path",
                weight=15,
                evidence=(
                    f"URL path/query uses evasion techniques: {', '.join(obfuscation_reasons)}"
                ),
            )
        )

    # 5. suspicious_query_redirect (weight 15)
    # Inspects query parameters for open redirect behavior pointing to an external destination
    if raw_query:
        try:
            query_pairs = parse_qsl(raw_query, keep_blank_values=True)
            for param_key, param_val in query_pairs:
                clean_key = param_key.lower().strip()
                if clean_key in _REDIRECT_PARAMS:
                    # External URL check (starts with http:// or https:// or //)
                    val_decoded = unquote(param_val).strip()
                    if (
                        val_decoded.startswith("http://")
                        or val_decoded.startswith("https://")
                        or val_decoded.startswith("//")
                    ):
                        dest_preview = val_decoded[:60]
                        signals.append(
                            IndicatorSignal(
                                id="suspicious_query_redirect",
                                label="Suspicious external redirect parameter",
                                weight=15,
                                evidence=(
                                    f"Query parameter '{param_key}' redirects to "
                                    f"external destination '{dest_preview}'"
                                ),
                            )
                        )
                        break
        except Exception:
            pass

    return signals
