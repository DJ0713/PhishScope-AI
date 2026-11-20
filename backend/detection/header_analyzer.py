"""
Header analysis module for PhishScope AI.

Pure function: given an `ExtractedEmail`, returns a list of `IndicatorSignal`
instances that describe suspicious header characteristics. No I/O, no network
calls, no global state mutation.
"""

from __future__ import annotations

import re

from detection.models import ExtractedEmail, IndicatorSignal

# ---------------------------------------------------------------------------
# Brand impersonation: display-name keywords mapped to expected domain fragments.
# A signal fires when the From display name contains the keyword but the actual
# sending domain does NOT contain the expected domain fragment.
# ---------------------------------------------------------------------------
_BRAND_DOMAINS: dict[str, str] = {
    "paypal": "paypal",
    "apple": "apple",
    "microsoft": "microsoft",
    "google": "google",
    "amazon": "amazon",
    "bank": "bank",
    "chase": "chase",
    "wells fargo": "wellsfargo",
    "netflix": "netflix",
}


def _extract_domain(address: str) -> str:
    """
    Return the domain portion of an email address (after '@'), lowercased.

    Strips angle-brackets, whitespace, and any trailing punctuation that
    sometimes leaks through when the full 'Display Name <addr>' string is
    passed without prior parsing.

    Returns an empty string if the address contains no '@' or is empty.
    """
    address = address.strip().lower()
    # Strip surrounding angle brackets first (e.g. "<user@domain.com>")
    if address.startswith("<"):
        address = address[1:]
    if address.endswith(">"):
        address = address[:-1]
    at_pos = address.rfind("@")
    if at_pos == -1:
        return ""
    domain = address[at_pos + 1 :].strip().rstrip(">")
    return domain


def _extract_display_name(sender: str) -> str:
    """
    Extract the display name from a 'Display Name <email@domain>' style string.

    Returns the full string lowercased if no angle-bracket pair is found.
    """
    match = re.match(r"^(.*?)\s*<[^>]+>\s*$", sender.strip())
    if match:
        return match.group(1).strip().lower()
    return sender.strip().lower()


def _extract_envelope_domain(headers: dict[str, str]) -> str:
    """
    Return the domain from the Return-Path header (envelope-from), lowercased.

    Returns an empty string when the header is absent or malformed.
    """
    return_path = headers.get("return-path", headers.get("Return-Path", ""))
    if not return_path:
        return ""
    # Return-Path may look like: <user@domain.com> or just user@domain.com
    match = re.search(r"<([^>]+)>", return_path)
    address = match.group(1) if match else return_path
    return _extract_domain(address)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def analyze_headers(email: ExtractedEmail) -> list[IndicatorSignal]:
    """
    Analyse email headers and return a list of `IndicatorSignal` instances.

    Each signal represents one specific, observable suspicious characteristic.
    The function is pure: it does not modify any external state and makes no
    network or file-system calls.

    Args:
        email: Parsed email represented as a frozen `ExtractedEmail` dataclass.

    Returns:
        A (possibly empty) list of `IndicatorSignal` instances.  Every signal
        has a non-empty `evidence` string sourced directly from the input.
    """
    signals: list[IndicatorSignal] = []

    from_domain = _extract_domain(email.sender)

    # ── 6.2  Reply-To mismatch (weight 20) ──────────────────────────────────
    if email.reply_to:
        reply_to_domain = _extract_domain(email.reply_to)
        if reply_to_domain and from_domain and reply_to_domain != from_domain:
            signals.append(
                IndicatorSignal(
                    id="reply_to_mismatch",
                    label="Reply-To domain differs from From domain",
                    weight=20,
                    evidence=(
                        f"From domain: '{from_domain}', Reply-To domain: '{reply_to_domain}'"
                    ),
                )
            )

    # ── 6.3  From display name brand impersonation (weight 25) ──────────────
    display_name = _extract_display_name(email.sender)
    for brand_keyword, expected_domain_fragment in _BRAND_DOMAINS.items():
        if brand_keyword not in display_name:
            continue
        # The domain is considered "legitimate" only when the expected fragment
        # appears as a full label boundary: equals the domain/subdomain, or is
        # immediately followed by a '.' (so "netflix.com" matches but
        # "netflix-suspend.xyz" does not).
        domain_has_brand = (
            from_domain == expected_domain_fragment
            or from_domain.startswith(expected_domain_fragment + ".")
            or ("." + expected_domain_fragment + ".") in from_domain
            or from_domain.endswith("." + expected_domain_fragment)
        )
        if not domain_has_brand:
            signals.append(
                IndicatorSignal(
                    id="from_display_name_impersonation",
                    label="From display name impersonates a known brand",
                    weight=25,
                    evidence=(
                        f"Display name contains '{brand_keyword}' but sending domain is "
                        f"'{from_domain}'"
                    ),
                )
            )
            # Only emit one impersonation signal per email (first match wins).
            break

    # ── 6.4  Absent authentication headers (weight 5 each) ──────────────────
    if not email.spf_header:
        signals.append(
            IndicatorSignal(
                id="missing_spf",
                label="SPF header is absent",
                weight=5,
                evidence="No Received-SPF or Authentication-Results SPF entry found in headers",
            )
        )

    if not email.dkim_header:
        signals.append(
            IndicatorSignal(
                id="missing_dkim",
                label="DKIM-Signature header is absent",
                weight=5,
                evidence="No DKIM-Signature header found in email headers",
            )
        )

    if not email.dmarc_header:
        signals.append(
            IndicatorSignal(
                id="missing_dmarc",
                label="DMARC authentication result is absent",
                weight=5,
                evidence="No DMARC result found in Authentication-Results header",
            )
        )

    # ── 6.5  Envelope-from / From domain mismatch (weight 15) ───────────────
    envelope_domain = _extract_envelope_domain(email.headers)
    if envelope_domain and from_domain and envelope_domain != from_domain:
        signals.append(
            IndicatorSignal(
                id="envelope_from_mismatch",
                label="Envelope-from (Return-Path) domain differs from From domain",
                weight=15,
                evidence=(f"From domain: '{from_domain}', Return-Path domain: '{envelope_domain}'"),
            )
        )

    return signals
