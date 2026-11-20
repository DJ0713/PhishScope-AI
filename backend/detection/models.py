"""
Shared frozen dataclasses used internally by detection modules and agents.

These types form the data contract between the detection layer and the
agent orchestration layer. They have no I/O side effects and no dependency
on the application layer (app/).

Note: app/schemas.py defines a separate Pydantic `Ioc` model used exclusively
for API request/response serialisation. The `Ioc` dataclass here is the internal
detection model passed between detection modules and agents.
"""

from dataclasses import dataclass
from typing import Literal


@dataclass(frozen=True)
class ExtractedEmail:
    sender: str
    reply_to: str | None
    recipients: list[str]
    subject: str
    date: str
    message_id: str
    headers: dict[str, str]
    body_text: str
    body_html: str | None
    urls: list[str]
    domains: list[str]
    ip_addresses: list[str]
    email_addresses: list[str]
    spf_header: str | None
    dkim_header: str | None
    dmarc_header: str | None


@dataclass(frozen=True)
class ParsedUrl:
    raw: str
    scheme: str
    registrable_domain: str
    full_host: str
    path: str
    query: str
    has_homoglyph: bool
    has_high_risk_tld: bool
    has_ip_literal: bool
    subdomain_count: int
    has_encoded_domain: bool


@dataclass(frozen=True)
class IndicatorSignal:
    id: str
    label: str
    weight: int
    evidence: str


@dataclass(frozen=True)
class Ioc:
    # Internal detection model.
    # app/schemas.py defines a separate Pydantic Ioc for API serialisation.
    type: str  # one of: "url", "domain", "email_address", "ip_address", "hash"
    value: str


@dataclass(frozen=True)
class ScoreResult:
    risk_score: int
    risk_level: Literal["low", "medium", "high", "critical"]
    verdict: Literal["benign", "suspicious", "malicious", "inconclusive"]
    confidence: Literal["low", "medium", "high"]
