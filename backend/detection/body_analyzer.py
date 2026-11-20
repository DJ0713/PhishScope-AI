"""
Body analysis module for PhishScope AI.

Pure function: given an `ExtractedEmail`, returns a list of `IndicatorSignal`
instances that describe suspicious body content. No I/O, no network calls, no
global state mutation.

Keyword data is loaded once at module import time from the bundled
`datasets/phishing_keywords.txt` file.
"""

from __future__ import annotations

from pathlib import Path
from urllib.parse import urlparse

from detection.models import ExtractedEmail, IndicatorSignal

# ---------------------------------------------------------------------------
# Keyword loading — executed once at import time
# ---------------------------------------------------------------------------

_KEYWORDS_FILE = Path(__file__).parent.parent.parent / "datasets" / "phishing_keywords.txt"

# ---------------------------------------------------------------------------
# Keyword categorisation
# Urgency keywords convey time-pressure or account-threat language.
# Credential/payment keywords solicit user credentials or financial data.
# ---------------------------------------------------------------------------

_URGENCY_KEYWORDS: frozenset[str] = frozenset(
    {
        "urgent",
        "immediately",
        "suspended",
        "unusual activity",
        "limited time",
        "action required",
        "security alert",
        "act now",
        "expire",
        "expires",
        "expiring",
        "unauthorized",
        "unauthorized access",
        "suspicious activity",
        "alert",
        "warning",
        "attention required",
        "response required",
        "final notice",
        "last chance",
        "24 hours",
        "48 hours",
        "immediately required",
        "access restricted",
        "access suspended",
        "locked",
        "blocked",
        "compromised",
    }
)

_CREDENTIAL_KEYWORDS: frozenset[str] = frozenset(
    {
        "verify",
        "confirm",
        "update",
        "click here",
        "login",
        "password",
        "account",
        "verify your",
        "confirm your",
        "update your",
        "reset password",
        "reset your password",
        "enter your",
        "provide your",
        "click the link",
        "click below",
        "sign in",
        "log in",
        "credentials",
        "billing information",
        "payment information",
        "credit card",
        "bank account",
        "social security",
        "validate",
        "reactivate",
        "verify identity",
        "confirm identity",
        "your account",
    }
)


def _load_all_keywords(path: Path) -> frozenset[str]:
    """
    Load keywords from *path*, one per line.

    Lines are stripped and lowercased; blank lines and comment lines (starting
    with '#') are ignored.  Returns an empty frozenset if the file is absent.
    """
    if not path.is_file():
        return frozenset()
    lines: list[str] = []
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        stripped = raw_line.strip().lower()
        if stripped and not stripped.startswith("#"):
            lines.append(stripped)
    return frozenset(lines)


# All keywords present in the file (loaded at import time, used for validation)
_ALL_KEYWORDS_FROM_FILE: frozenset[str] = _load_all_keywords(_KEYWORDS_FILE)


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _match_keywords(body_lower: str, keywords: frozenset[str]) -> list[str]:
    """
    Return a sorted list of keywords from *keywords* that appear in *body_lower*.

    Uses a substring search so multi-word phrases are handled correctly.
    """
    return sorted(kw for kw in keywords if kw in body_lower)


def _extract_domain(url: str) -> str:
    """
    Return the netloc (host + optional port) from *url*, lowercased.

    Returns an empty string on parse failure.
    """
    try:
        parsed = urlparse(url)
        netloc = parsed.netloc.lower()
        # Strip port if present
        return netloc.split(":")[0] if ":" in netloc else netloc
    except Exception:
        return ""


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def analyze_body(email: ExtractedEmail) -> list[IndicatorSignal]:
    """
    Analyse the email body content and return a list of `IndicatorSignal` instances.

    Each signal represents one specific, observable suspicious characteristic.
    The function is pure: it does not modify any external state and makes no
    network or file-system calls after the module-level keyword data is loaded.

    Args:
        email: Parsed email represented as a frozen `ExtractedEmail` dataclass.

    Returns:
        A (possibly empty) list of `IndicatorSignal` instances. Every signal
        has a non-empty `evidence` string sourced directly from the input.
    """
    signals: list[IndicatorSignal] = []

    # Combine plain text and stripped HTML for keyword searching.
    body_parts: list[str] = []
    if email.body_text:
        body_parts.append(email.body_text)
    if email.body_html:
        body_parts.append(email.body_html)
    body_combined = " ".join(body_parts).lower()

    # ── 7.2  Urgency language signal (weight 10 per keyword, capped at 30) ──
    matched_urgency = _match_keywords(body_combined, _URGENCY_KEYWORDS)
    if matched_urgency:
        raw_weight = len(matched_urgency) * 10
        capped_weight = min(raw_weight, 30)
        signals.append(
            IndicatorSignal(
                id="urgency_language",
                label="Urgency language detected in body",
                weight=capped_weight,
                evidence=f"Matched urgency keywords: {', '.join(matched_urgency)}",
            )
        )

    # ── 7.3  Credential/payment request signal (weight 20) ──────────────────
    matched_creds = _match_keywords(body_combined, _CREDENTIAL_KEYWORDS)
    if matched_creds:
        signals.append(
            IndicatorSignal(
                id="credential_request_body",
                label="Credential or payment request detected in body",
                weight=20,
                evidence=f"Matched credential/payment keywords: {', '.join(matched_creds)}",
            )
        )

    # ── 7.4  Excessive URL domains signal (weight 15, fires when > 3) ────────
    distinct_domains: set[str] = set()
    for url in email.urls:
        domain = _extract_domain(url)
        if domain:
            distinct_domains.add(domain)

    if len(distinct_domains) > 3:
        sorted_domains = sorted(distinct_domains)
        signals.append(
            IndicatorSignal(
                id="excessive_url_domains",
                label="More than 3 distinct domains in body URLs",
                weight=15,
                evidence=f"Distinct domains found: {', '.join(sorted_domains)}",
            )
        )

    return signals
