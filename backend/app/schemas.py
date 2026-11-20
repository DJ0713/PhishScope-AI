"""
PhishScope AI — Pydantic v2 API request/response schemas.

All models used at the FastAPI boundary are defined here. Detection modules
use separate frozen dataclasses from ``detection/models.py`` for internal
representations; this file is strictly for serialisation and validation at the
HTTP layer.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, field_validator, model_validator

# ── Constants ─────────────────────────────────────────────────────────────────

_MAX_EMAIL_BYTES: int = 10 * 1024 * 1024  # 10 MB
_MAX_URL_CHARS: int = 2048

# ── Request schemas ───────────────────────────────────────────────────────────


class AnalysisRequest(BaseModel):
    """
    Submission payload for a new phishing investigation.

    Exactly one of ``raw_email`` or ``url`` must be supplied.
    Supplying both or neither is a validation error.
    """

    model_config = ConfigDict(str_strip_whitespace=True, frozen=True)

    raw_email: str | None = None
    url: str | None = None

    @model_validator(mode="after")
    def _check_exactly_one_field(self) -> AnalysisRequest:
        """Reject submissions where both or neither input fields are set."""
        has_email = self.raw_email is not None and self.raw_email != ""
        has_url = self.url is not None and self.url != ""

        if has_email and has_url:
            raise ValueError("Provide either 'raw_email' or 'url', not both.")
        if not has_email and not has_url:
            raise ValueError("One of 'raw_email' or 'url' is required.")

        # Size guards — applied here because str_strip_whitespace has already run.
        if has_email and len(self.raw_email.encode("utf-8")) > _MAX_EMAIL_BYTES:  # type: ignore[union-attr]
            raise ValueError(
                f"'raw_email' exceeds the maximum size of {_MAX_EMAIL_BYTES} bytes (10 MB)."
            )
        if has_url and len(self.url) > _MAX_URL_CHARS:  # type: ignore[arg-type]
            raise ValueError(f"'url' exceeds the maximum length of {_MAX_URL_CHARS} characters.")

        return self


# ── Signal and mapping schemas ────────────────────────────────────────────────


class Signal(BaseModel):
    """
    A single observable indicator that contributes to the risk score.

    ``evidence`` must reference a specific, non-empty string from the input
    so that every verdict is traceable to a concrete observation.
    """

    id: str
    label: str
    weight: int
    evidence: str

    @field_validator("evidence", mode="after")
    @classmethod
    def _evidence_non_empty(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("'evidence' must not be blank.")
        return v


class MitreMapping(BaseModel):
    """
    A validated mapping from an observed signal to a MITRE ATT&CK technique.

    ``technique_id`` has been validated against the local ATT&CK dataset before
    this model is constructed. ``evidence`` must name the specific signal that
    triggered the mapping.
    """

    technique_id: str
    technique_name: str
    tactic: str
    evidence: str

    @field_validator("evidence", mode="after")
    @classmethod
    def _evidence_non_empty(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("'evidence' must not be blank.")
        return v


# ── IOC schema ────────────────────────────────────────────────────────────────


class Ioc(BaseModel):
    """
    An indicator of compromise extracted from the submission.

    Values are always rendered as plain text in the UI — never as links.
    """

    type: Literal["url", "domain", "email_address", "ip_address", "hash"]
    value: str


# ── Investigation result schemas ──────────────────────────────────────────────


class InvestigationResult(BaseModel):
    """
    The complete output of a phishing investigation pipeline run.

    ``risk_score`` is clamped to [0, 100] by the risk scorer before this
    model is constructed, and the validator below enforces that contract at
    the API boundary as a defence-in-depth measure.
    """

    id: str
    analyzed_at: str
    verdict: Literal["benign", "suspicious", "malicious", "inconclusive"]
    risk_level: Literal["low", "medium", "high", "critical"]
    confidence: Literal["low", "medium", "high"]
    risk_score: int
    signals: list[Signal]
    mitre_mappings: list[MitreMapping]
    iocs: list[Ioc]
    summary: str
    recommended_actions: list[str]

    @field_validator("risk_score", mode="after")
    @classmethod
    def _risk_score_in_range(cls, v: int) -> int:
        if not (0 <= v <= 100):
            raise ValueError(f"'risk_score' must be between 0 and 100, got {v}.")
        return v


class HistoryEntry(BaseModel):
    """
    A compact summary row returned by the history list endpoint.

    Contains enough information to render a table row without loading the full
    ``InvestigationResult``.
    """

    id: str
    analyzed_at: str
    verdict: Literal["benign", "suspicious", "malicious", "inconclusive"]
    risk_level: Literal["low", "medium", "high", "critical"]
    risk_score: int
    subject: str
