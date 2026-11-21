"""
PhishScope AI — Analysis route handler.

Implements POST /api/v1/analyze for triggering investigation pipelines
on raw email strings or URLs.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from fastapi import APIRouter, Depends, HTTPException, Request, status

from agents.orchestrator import OrchestrationError, Orchestrator
from app.db import save_investigation
from app.main import get_orchestrator
from app.schemas import AnalysisRequest, InvestigationResult
from detection.email_parser import parse_email

if TYPE_CHECKING:
    pass

logger = logging.getLogger(__name__)

router = APIRouter(tags=["investigation"])

_INTERNAL_ERROR_DETAIL = "An internal error occurred. Check server logs."


def _extract_subject(request: AnalysisRequest) -> str:
    """
    Extract a brief subject/title from the request for indexing in the database.

    For emails: extracts Subject header if available, fallback to 'Email submission'.
    For URLs: returns the URL itself (or truncated if very long).
    """
    if request.raw_email:
        try:
            parsed = parse_email(request.raw_email)
            if parsed.subject.strip():
                return parsed.subject.strip()
        except Exception:
            logger.debug("Failed to extract subject from email string; using fallback.")
        return "Email submission"

    if request.url:
        return request.url.strip()

    return "Unknown submission"


@router.post(
    "/analyze",
    response_model=InvestigationResult,
    status_code=status.HTTP_200_OK,
    summary="Analyze an email or URL submission",
    description=(
        "Executes the multi-agent investigation pipeline on the submitted email or URL. "
        "Returns evidence-backed threat reports mapped to MITRE ATT&CK."
    ),
)
async def analyze(
    payload: AnalysisRequest,
    req: Request,
    orchestrator: Orchestrator = Depends(get_orchestrator),
) -> InvestigationResult:
    """
    Run an end-to-end phishing investigation.

    Args:
        payload: Validated AnalysisRequest (email or URL).
        req: FastAPI Request (to access app.state.db_path).
        orchestrator: Injected Orchestrator instance.

    Returns:
        InvestigationResult model.

    Raises:
        HTTPException(500): When OrchestrationError or database error occurs.
    """
    try:
        result = orchestrator.run(payload)
    except OrchestrationError as exc:
        logger.error("Investigation failed due to orchestration error: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=_INTERNAL_ERROR_DETAIL,
        ) from exc
    except Exception as exc:
        logger.exception("Unexpected exception during investigation orchestration: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=_INTERNAL_ERROR_DETAIL,
        ) from exc

    # Persist investigation result
    db_path = getattr(req.app.state, "db_path", ":memory:")
    subject = _extract_subject(payload)

    try:
        save_investigation(result, subject, db_path)
    except Exception as exc:
        logger.exception("Failed to persist investigation result to database: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=_INTERNAL_ERROR_DETAIL,
        ) from exc

    return result
