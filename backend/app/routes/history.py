"""
PhishScope AI — History route handler.

Implements GET /api/v1/history and GET /api/v1/history/{id} for querying past investigations.
"""

from __future__ import annotations

import logging
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, Request, status
from fastapi import Path as FastApiPath

from app.db import get_history, get_investigation_by_id
from app.schemas import HistoryEntry, InvestigationResult

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/history", tags=["history"])

_INTERNAL_ERROR_DETAIL = "An internal error occurred. Check server logs."


@router.get(
    "",
    response_model=list[HistoryEntry],
    status_code=status.HTTP_200_OK,
    summary="List past investigations",
    description="Returns a paginated list of past investigations ordered newest first.",
)
async def list_history(
    req: Request,
    limit: Annotated[int, Query(ge=1, le=100, description="Max number of entries to return")] = 50,
    offset: Annotated[int, Query(ge=0, description="Pagination offset")] = 0,
) -> list[HistoryEntry]:
    """
    Retrieve paginated history entries.

    Args:
        req: FastAPI Request to access app.state.db_path.
        limit: Number of items to return (1-100, default 50).
        offset: Number of items to skip (>= 0, default 0).

    Returns:
        List of HistoryEntry objects.
    """
    db_path = getattr(req.app.state, "db_path", ":memory:")
    try:
        return get_history(limit=limit, offset=offset, db_path=db_path)
    except Exception as exc:
        logger.exception("Failed to query investigation history: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=_INTERNAL_ERROR_DETAIL,
        ) from exc


@router.get(
    "/{id}",
    response_model=InvestigationResult,
    status_code=status.HTTP_200_OK,
    summary="Get investigation by ID",
    description="Retrieves a complete stored investigation report by its unique identifier.",
)
async def get_investigation(
    req: Request,
    id: Annotated[str, FastApiPath(description="Investigation UUID")],
) -> InvestigationResult:
    """
    Retrieve a full InvestigationResult by investigation ID.

    Args:
        req: FastAPI Request to access app.state.db_path.
        id: Unique investigation identifier.

    Returns:
        InvestigationResult model.

    Raises:
        HTTPException(404): If the investigation is not found.
        HTTPException(500): On database failure.
    """
    db_path = getattr(req.app.state, "db_path", ":memory:")
    try:
        result = get_investigation_by_id(id=id, db_path=db_path)
    except Exception as exc:
        logger.exception("Failed to query investigation by id '%s': %s", id, exc)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=_INTERNAL_ERROR_DETAIL,
        ) from exc

    if result is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Investigation with ID '{id}' was not found.",
        )

    return result
