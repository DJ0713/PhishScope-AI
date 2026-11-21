"""
API tests for GET /api/v1/history and GET /api/v1/history/{id} (Task 23).
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.config import settings
from app.db import save_investigation
from app.main import create_app
from app.schemas import InvestigationResult, Ioc, MitreMapping, Signal


def _make_investigation(
    res_id: str | None = None,
    verdict: str = "suspicious",
    risk_level: str = "medium",
    risk_score: int = 40,
    timestamp: str | None = None,
) -> InvestigationResult:
    return InvestigationResult(
        id=res_id or str(uuid.uuid4()),
        analyzed_at=timestamp or datetime.now(UTC).isoformat(),
        verdict=verdict,  # type: ignore[arg-type]
        risk_level=risk_level,  # type: ignore[arg-type]
        confidence="medium",
        risk_score=risk_score,
        signals=[
            Signal(
                id="SIG_1",
                label="Signal One",
                weight=20,
                evidence="Evidence one",
            )
        ],
        mitre_mappings=[
            MitreMapping(
                technique_id="T1566.002",
                technique_name="Spearphishing Link",
                tactic="Initial Access",
                evidence="SIG_1",
            )
        ],
        iocs=[Ioc(type="domain", value="suspicious.com")],
        summary="Investigation completed.",
        recommended_actions=["Verify sender identity"],
    )


def test_get_history_empty(tmp_path: Path):
    """GET /api/v1/history on empty DB returns 200 and an empty list."""
    temp_db = tmp_path / "test_hist_empty.db"

    with patch.object(settings, "database_path", temp_db):
        app = create_app()
        with TestClient(app) as client:
            resp = client.get("/api/v1/history")
            assert resp.status_code == 200
            assert resp.json() == []


def test_get_history_multiple_ordering_and_pagination(tmp_path: Path):
    """GET /api/v1/history returns records ordered newest first with limit/offset."""
    temp_db = tmp_path / "test_hist_multi.db"

    with patch.object(settings, "database_path", temp_db):
        app = create_app()
        with TestClient(app) as client:
            # Seed 3 investigations with timestamps
            inv1 = _make_investigation(timestamp="2024-01-01T12:00:00Z", risk_score=10)
            inv2 = _make_investigation(timestamp="2024-01-02T12:00:00Z", risk_score=20)
            inv3 = _make_investigation(timestamp="2024-01-03T12:00:00Z", risk_score=30)

            save_investigation(inv1, "Subject 1", temp_db)
            save_investigation(inv2, "Subject 2", temp_db)
            save_investigation(inv3, "Subject 3", temp_db)

            # Default limit=50, offset=0
            resp = client.get("/api/v1/history")
            assert resp.status_code == 200
            data = resp.json()
            assert len(data) == 3
            # Check descending order
            assert [item["id"] for item in data] == [inv3.id, inv2.id, inv1.id]
            assert [item["subject"] for item in data] == ["Subject 3", "Subject 2", "Subject 1"]

            # Pagination limit=1, offset=1
            p_resp = client.get("/api/v1/history?limit=1&offset=1")
            assert p_resp.status_code == 200
            p_data = p_resp.json()
            assert len(p_data) == 1
            assert p_data[0]["id"] == inv2.id


def test_get_history_invalid_pagination_parameters(tmp_path: Path):
    """GET /api/v1/history rejects limit < 1 or limit > 100 or offset < 0 with HTTP 422."""
    temp_db = tmp_path / "test_hist_params.db"

    with patch.object(settings, "database_path", temp_db):
        app = create_app()
        with TestClient(app) as client:
            resp_zero_limit = client.get("/api/v1/history?limit=0")
            assert resp_zero_limit.status_code == 422

            resp_high_limit = client.get("/api/v1/history?limit=101")
            assert resp_high_limit.status_code == 422

            resp_neg_offset = client.get("/api/v1/history?offset=-1")
            assert resp_neg_offset.status_code == 422


def test_get_investigation_by_id_success(tmp_path: Path):
    """GET /api/v1/history/{id} returns full InvestigationResult model."""
    temp_db = tmp_path / "test_get_by_id.db"

    with patch.object(settings, "database_path", temp_db):
        app = create_app()
        with TestClient(app) as client:
            inv = _make_investigation()
            save_investigation(inv, "Test Investigation", temp_db)

            resp = client.get(f"/api/v1/history/{inv.id}")
            assert resp.status_code == 200
            data = resp.json()

            assert data["id"] == inv.id
            assert data["verdict"] == inv.verdict
            assert data["risk_level"] == inv.risk_level
            assert data["risk_score"] == inv.risk_score
            assert len(data["signals"]) == 1
            assert data["signals"][0]["id"] == "SIG_1"
            assert len(data["mitre_mappings"]) == 1
            assert data["mitre_mappings"][0]["technique_id"] == "T1566.002"
            assert len(data["iocs"]) == 1
            assert data["iocs"][0]["value"] == "suspicious.com"


def test_get_investigation_by_id_not_found(tmp_path: Path):
    """GET /api/v1/history/{unknown_id} returns HTTP 404."""
    temp_db = tmp_path / "test_not_found.db"

    with patch.object(settings, "database_path", temp_db):
        app = create_app()
        with TestClient(app) as client:
            unknown_id = str(uuid.uuid4())
            resp = client.get(f"/api/v1/history/{unknown_id}")
            assert resp.status_code == 404
            assert f"Investigation with ID '{unknown_id}' was not found" in resp.json()["detail"]


def test_history_db_error_returns_sanitized_500(tmp_path: Path):
    """Database query errors in history endpoints return sanitized HTTP 500."""
    temp_db = tmp_path / "test_hist_err.db"

    with patch.object(settings, "database_path", temp_db):
        app = create_app()
        with TestClient(app) as client:
            with patch("app.routes.history.get_history", side_effect=OSError("Disk failure")):
                resp = client.get("/api/v1/history")
                assert resp.status_code == 500
                assert resp.json()["detail"] == "An internal error occurred. Check server logs."

            with patch(
                "app.routes.history.get_investigation_by_id", side_effect=OSError("Disk failure")
            ):
                resp = client.get(f"/api/v1/history/{uuid.uuid4()}")
                assert resp.status_code == 500
                assert resp.json()["detail"] == "An internal error occurred. Check server logs."
