"""
URL extraction and structural analysis.

All functions are pure: no I/O, no network calls, no global state mutation.
"""

from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path
from urllib.parse import unquote, urlparse

from detection.models import ParsedUrl

# ---------------------------------------------------------------------------
# Default reference data locations
# ---------------------------------------------------------------------------

_DATASETS_DIR = Path(__file__).parent.parent.parent / "datasets"
_DEFAULT_TLD_PATH = _DATASETS_DIR / "suspicious_tlds.txt"
_DEFAULT_HOMOGLYPH_PATH = _DATASETS_DIR / "homoglyph_map.json"


def load_suspicious_tlds(path: Path | None = None) -> frozenset[str]:
    """
    Load suspicious TLDs from *path*, one per line without leading dot.

    Lines are stripped and lowercased; blank lines and comments starting
    with '#' are skipped. Returns an empty frozenset if the file is absent.
    """
    file_path = path or _DEFAULT_TLD_PATH
    if not file_path.is_file():
        return frozenset()
    tlds: list[str] = []
    for line in file_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip().lower()
        if stripped and not stripped.startswith("#"):
            tlds.append(stripped.lstrip("."))
    return frozenset(tlds)


def load_homoglyph_map(path: Path | None = None) -> dict[str, str]:
    """
    Load Unicode confusable character map from JSON file at *path*.

    Returns an empty dict if the file is absent or malformed.
    """
    file_path = path or _DEFAULT_HOMOGLYPH_PATH
    if not file_path.is_file():
        return {}
    try:
        content = json.loads(file_path.read_text(encoding="utf-8"))
        if isinstance(content, dict):
            return {str(k): str(v) for k, v in content.items()}
        return {}
    except Exception:
        return {}


# ---------------------------------------------------------------------------
# URL extraction
# ---------------------------------------------------------------------------

# Matches http(s) and ftp URLs in arbitrary text.
# Uses a permissive pattern that captures the full URL including query/fragment.
_URL_PATTERN = re.compile(
    r"""
    (?:https?://|ftp://)          # required scheme
    (?:[^\s<>"'\[\]{}|\\^`]+)     # host + path + query + fragment chars
    """,
    re.VERBOSE | re.IGNORECASE,
)

# Characters that often trail a URL inside punctuation but are not part of it.
_TRAILING_JUNK = re.compile(r"[.,;:!?)'\">\]]+$")


def _clean_url(raw: str) -> str:
    """Strip common trailing punctuation that is not part of the URL."""
    return _TRAILING_JUNK.sub("", raw)


def extract_urls(text: str) -> list[str]:
    """
    Extract all HTTP/HTTPS/FTP URLs from *text* using pattern matching only.

    Returns a deduplicated list preserving first-occurrence order.
    No network calls are made.
    """
    seen: set[str] = set()
    result: list[str] = []
    for match in _URL_PATTERN.finditer(text):
        url = _clean_url(match.group(0))
        if url and url not in seen:
            seen.add(url)
            result.append(url)
    return result


# ---------------------------------------------------------------------------
# URL structural analysis
# ---------------------------------------------------------------------------

# Matches a bare IPv4 address (no port).
_IPV4_RE = re.compile(r"^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$")


def _is_ip_literal(host: str) -> bool:
    """Return True if *host* is an IPv4 or IPv6 address literal."""
    # Strip port if present (host:port form)
    # IPv6 literals in URLs are wrapped in brackets: [::1]
    bare = host
    if bare.startswith("[") and "]" in bare:
        bare = bare[1 : bare.index("]")]
    elif ":" in bare:
        # IPv4 with port or bare IPv6 without brackets — try stripping port
        parts = bare.rsplit(":", 1)
        if parts[-1].isdigit():
            bare = parts[0]

    try:
        ipaddress.ip_address(bare)
        return True
    except ValueError:
        return False


def _has_encoded_domain(host: str) -> bool:
    """Return True if *host* contains percent-encoded characters."""
    return "%" in host


def _check_homoglyphs(domain: str, homoglyph_map: dict[str, str]) -> bool:
    """Return True if any character in *domain* appears as a key in homoglyph_map."""
    return any(ch in homoglyph_map for ch in domain)


def _extract_registrable_domain_and_tld(host: str) -> tuple[str, str]:
    """
    Return (registrable_domain, tld) from a hostname.

    Registrable domain = the last two dot-separated labels (e.g. 'example.com').
    TLD = the rightmost label (e.g. 'com').

    For hosts with only one label (e.g. 'localhost') the registrable_domain equals
    the host itself and the TLD is empty.
    """
    # Strip port if present
    bare_host = host.split(":")[0] if ":" in host and not host.startswith("[") else host
    # Lowercase for comparison
    bare_host = bare_host.lower()
    labels = bare_host.split(".")
    if len(labels) >= 2:
        tld = labels[-1]
        registrable_domain = f"{labels[-2]}.{labels[-1]}"
    else:
        tld = ""
        registrable_domain = bare_host
    return registrable_domain, tld


def _count_subdomains(host: str, registrable_domain: str) -> int:
    """
    Count subdomain labels — labels before the registrable domain.

    Example: 'a.b.c.example.com' with registrable_domain='example.com' → 3
    """
    has_port = ":" in host and not host.startswith("[")
    bare_host = (host.split(":")[0] if has_port else host).lower()
    labels = bare_host.split(".")
    # Registrable domain always occupies the last 2 labels
    if len(labels) <= 2:
        return 0
    return len(labels) - 2


def parse_url(
    url: str,
    tld_list: frozenset[str],
    homoglyph_map: dict[str, str],
) -> ParsedUrl:
    """
    Parse *url* into a :class:`ParsedUrl` with structural flags populated.

    Parameters
    ----------
    url:
        A raw URL string (may be untrusted input).
    tld_list:
        Set of high-risk TLD strings without a leading dot, e.g. ``frozenset({"xyz", "tk"})``.
    homoglyph_map:
        Maps lookalike Unicode characters to their ASCII equivalents,
        e.g. ``{"а": "a", "о": "o"}``.  Keys are the suspicious chars.

    Returns
    -------
    ParsedUrl
        Fully populated, frozen dataclass.  No network calls are made.
    """
    parsed = urlparse(url)

    scheme = parsed.scheme.lower()
    full_host = parsed.netloc  # may include port

    # Determine IP literal status
    ip_literal = _is_ip_literal(full_host)

    # Encoded domain check (before unquoting)
    encoded_domain = _has_encoded_domain(full_host)

    # Registrable domain and TLD
    registrable_domain, tld = _extract_registrable_domain_and_tld(full_host)

    # High-risk TLD check
    high_risk_tld = tld.lower() in tld_list if tld else False

    # Homoglyph check — operate on the host before unquoting
    # Decode percent-encoding in domain so encoded Unicode chars are detected
    try:
        decoded_host = unquote(full_host, encoding="utf-8", errors="replace")
    except Exception:
        decoded_host = full_host
    homoglyph = _check_homoglyphs(decoded_host, homoglyph_map)

    # Subdomain count — meaningful only for non-IP hosts
    subdomain_count = 0 if ip_literal else _count_subdomains(full_host, registrable_domain)

    return ParsedUrl(
        raw=url,
        scheme=scheme,
        registrable_domain=registrable_domain,
        full_host=full_host,
        path=parsed.path,
        query=parsed.query,
        has_homoglyph=homoglyph,
        has_high_risk_tld=high_risk_tld,
        has_ip_literal=ip_literal,
        subdomain_count=subdomain_count,
        has_encoded_domain=encoded_domain,
    )
