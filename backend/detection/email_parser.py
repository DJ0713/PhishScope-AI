"""
Email parsing module.

Parses a raw RFC 2822 email string into an :class:`~detection.models.ExtractedEmail`
frozen dataclass. All functions are pure: no I/O, no network calls, no global
state mutation.
"""

from __future__ import annotations

import html.parser
import ipaddress
import re
from email import message_from_string
from email.message import Message
from email.policy import compat32

from detection.models import ExtractedEmail
from detection.url_extractor import extract_urls

# ---------------------------------------------------------------------------
# Sanitisation
# ---------------------------------------------------------------------------

# Strip null bytes and control characters < 0x20, but preserve:
#   \x09 (HT / tab), \x0A (LF / newline), \x0D (CR / carriage return)
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0B\x0C\x0E-\x1F]")


def _sanitise(raw: str) -> str:
    """Remove unsafe control characters from a raw email string."""
    return _CONTROL_CHAR_RE.sub("", raw)


# ---------------------------------------------------------------------------
# HTML stripping
# ---------------------------------------------------------------------------


class _HTMLTextExtractor(html.parser.HTMLParser):
    """Minimal HTML parser that collects only text nodes."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._parts: list[str] = []

    def handle_data(self, data: str) -> None:  # noqa: D102
        self._parts.append(data)

    def get_text(self) -> str:  # noqa: D102
        return " ".join(self._parts)


def _strip_html(html_text: str) -> str:
    """Return plain text extracted from *html_text* with all tags removed."""
    extractor = _HTMLTextExtractor()
    try:
        extractor.feed(html_text)
    except html.parser.HTMLParseError:
        # Fall back to a simple regex strip if the parser chokes on malformed HTML
        return re.sub(r"<[^>]+>", " ", html_text)
    return extractor.get_text()


# ---------------------------------------------------------------------------
# Regex patterns for indicator extraction
# ---------------------------------------------------------------------------

# IPv4 address
_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
)

# IPv6 address (abbreviated forms including :: and full 8-group)
_IPV6_RE = re.compile(
    r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b"
    r"|::(?:[0-9a-fA-F]{1,4}:)*[0-9a-fA-F]{1,4}"
    r"|(?:[0-9a-fA-F]{1,4}:)*[0-9a-fA-F]{1,4}::"
)

# Email address
_EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}")

# Domain name: must have at least two dot-separated labels; not all digits
# Excludes bare IP addresses (filtered separately).
_DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]*[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b")


def _extract_ips(text: str) -> list[str]:
    """Return a deduplicated list of IPv4 and IPv6 address strings found in *text*."""
    seen: set[str] = set()
    result: list[str] = []

    for match in _IPV4_RE.finditer(text):
        ip = match.group(0)
        if ip not in seen:
            # Validate using ipaddress to filter false positives
            try:
                ipaddress.IPv4Address(ip)
                seen.add(ip)
                result.append(ip)
            except ValueError:
                pass

    for match in _IPV6_RE.finditer(text):
        ip = match.group(0)
        if ip not in seen:
            try:
                ipaddress.IPv6Address(ip)
                seen.add(ip)
                result.append(ip)
            except ValueError:
                pass

    return result


def _extract_email_addresses(text: str) -> list[str]:
    """Return a deduplicated list of email address strings found in *text*."""
    seen: set[str] = set()
    result: list[str] = []
    for match in _EMAIL_RE.finditer(text):
        addr = match.group(0).lower()
        if addr not in seen:
            seen.add(addr)
            result.append(addr)
    return result


def _extract_domains(text: str, ips: list[str]) -> list[str]:
    """
    Return a deduplicated list of domain names found in *text*.

    IP addresses (already extracted separately) are excluded so they don't
    appear in both ``domains`` and ``ip_addresses``.
    """
    ip_set = set(ips)
    seen: set[str] = set()
    result: list[str] = []
    for match in _DOMAIN_RE.finditer(text):
        domain = match.group(0).lower()
        if domain not in seen and domain not in ip_set:
            seen.add(domain)
            result.append(domain)
    return result


# ---------------------------------------------------------------------------
# Header helpers
# ---------------------------------------------------------------------------


def _get_header(msg: Message, name: str) -> str:
    """Return the first value of *name* header, decoded and stripped; '' if absent."""
    value = msg.get(name, "")
    return str(value).strip() if value else ""


def _get_all_headers(msg: Message) -> dict[str, str]:
    """
    Return all header fields as a flat ``{name: value}`` dict (lowercase keys).

    When a header appears more than once, the values are joined with "; ".
    """
    result: dict[str, list[str]] = {}
    for key, value in msg.items():
        normalised_key = key.lower()
        result.setdefault(normalised_key, []).append(str(value).strip())
    return {k: "; ".join(v) for k, v in result.items()}


def _extract_recipients(msg: Message) -> list[str]:
    """Extract all recipient addresses from To, Cc, and Bcc headers."""
    recipients: list[str] = []
    seen: set[str] = set()
    for header in ("to", "cc", "bcc"):
        raw = msg.get(header, "") or ""
        # Each header may contain comma-separated addresses; extract bare addresses
        for addr in _EMAIL_RE.findall(str(raw)):
            addr_lower = addr.lower()
            if addr_lower not in seen:
                seen.add(addr_lower)
                recipients.append(addr_lower)
    return recipients


# ---------------------------------------------------------------------------
# Body extraction
# ---------------------------------------------------------------------------


def _extract_body(msg: Message) -> tuple[str, str | None]:
    """
    Walk the MIME tree and return ``(body_text, body_html)``.

    - Prefers ``text/plain`` parts; falls back to stripping ``text/html``.
    - ``body_html`` is the raw HTML string if present, else None.
    - Both values are decoded strings (not bytes).
    """
    plain_parts: list[str] = []
    html_parts: list[str] = []

    for part in msg.walk():
        content_type = part.get_content_type()
        # Skip multipart container parts
        if part.get_content_maintype() == "multipart":
            continue
        # Determine charset
        charset = part.get_content_charset() or "utf-8"
        try:
            payload = part.get_payload(decode=True)
        except Exception:
            continue
        if not isinstance(payload, bytes):
            continue
        try:
            decoded = payload.decode(charset, errors="replace")
        except (LookupError, UnicodeDecodeError):
            decoded = payload.decode("utf-8", errors="replace")

        if content_type == "text/plain":
            plain_parts.append(decoded)
        elif content_type == "text/html":
            html_parts.append(decoded)

    if plain_parts:
        body_text = "\n".join(plain_parts)
        body_html = "\n".join(html_parts) if html_parts else None
        return body_text, body_html

    if html_parts:
        raw_html = "\n".join(html_parts)
        body_text = _strip_html(raw_html)
        return body_text, raw_html

    # Non-MIME or single-part message fallback
    raw_payload = msg.get_payload(decode=True)
    if isinstance(raw_payload, bytes):
        charset = msg.get_content_charset() or "utf-8"
        try:
            body_text = raw_payload.decode(charset, errors="replace")
        except (LookupError, UnicodeDecodeError):
            body_text = raw_payload.decode("utf-8", errors="replace")
        return body_text, None

    # Last resort: treat payload as a string directly
    fallback = str(msg.get_payload()) if msg.get_payload() else ""
    return fallback, None


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def parse_email(raw: str) -> ExtractedEmail:
    """
    Parse a raw RFC 2822 email string into a fully-populated :class:`ExtractedEmail`.

    Parameters
    ----------
    raw:
        The complete raw email string, including headers and body.  May be
        untrusted input; control characters are stripped before parsing.

    Returns
    -------
    ExtractedEmail
        A frozen dataclass with all structural fields populated.  No network
        calls are made.
    """
    # Step 1: sanitise — strip null bytes and unsafe control characters
    sanitised = _sanitise(raw)

    # Step 2: parse with stdlib email module
    # compat32 policy preserves header decoding behaviour consistent with
    # older emails and avoids exceptions on malformed headers.
    msg: Message = message_from_string(sanitised, policy=compat32)

    # ── Headers ──────────────────────────────────────────────────────────────
    all_headers = _get_all_headers(msg)

    sender = _get_header(msg, "from")
    reply_to_raw = _get_header(msg, "reply-to")
    reply_to: str | None = reply_to_raw if reply_to_raw else None
    subject = _get_header(msg, "subject")
    date = _get_header(msg, "date")
    message_id = _get_header(msg, "message-id")

    recipients = _extract_recipients(msg)

    # ── Authentication headers ────────────────────────────────────────────────
    # Presence/absence only — no live DNS lookups
    spf_raw = _get_header(msg, "received-spf")
    spf_header: str | None = spf_raw if spf_raw else None

    dkim_raw = _get_header(msg, "dkim-signature")
    dkim_header: str | None = dkim_raw if dkim_raw else None

    # DMARC may appear in Authentication-Results or a dedicated DMARC header
    auth_results = _get_header(msg, "authentication-results")
    dmarc_raw = _get_header(msg, "dmarc")
    dmarc_header: str | None = None
    if dmarc_raw:
        dmarc_header = dmarc_raw
    elif "dmarc=" in auth_results.lower():
        dmarc_header = auth_results

    # ── Body ─────────────────────────────────────────────────────────────────
    body_text, body_html = _extract_body(msg)

    # ── Indicators from body + header text ───────────────────────────────────
    # Combine headers and body into a single searchable blob
    combined = "\n".join([sender, reply_to or "", subject, body_text] + list(all_headers.values()))

    # Extract URLs from both plain text and raw HTML (href attributes live in the HTML)
    url_source = body_text if body_html is None else body_text + "\n" + body_html
    urls = extract_urls(url_source)
    ip_addresses = _extract_ips(combined)
    email_addresses = _extract_email_addresses(combined)
    domains = _extract_domains(combined, ip_addresses)

    return ExtractedEmail(
        sender=sender,
        reply_to=reply_to,
        recipients=recipients,
        subject=subject,
        date=date,
        message_id=message_id,
        headers=all_headers,
        body_text=body_text,
        body_html=body_html,
        urls=urls,
        domains=domains,
        ip_addresses=ip_addresses,
        email_addresses=email_addresses,
        spf_header=spf_header,
        dkim_header=dkim_header,
        dmarc_header=dmarc_header,
    )
