"""
API tests for POST /api/v1/analyze (Task 22).

Verifies submission handling, input validation, DB persistence, error handling,
and sanitized error responses.
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

from agents.orchestrator import OrchestrationError
from app.config import settings
from app.db import get_history, get_investigation_by_id
from app.main import create_app

_FIXTURES_DIR = Path(__file__).parent / "fixtures"


def test_analyze_valid_phishing_email(tmp_path: Path):
    """POST /api/v1/analyze with valid phishing email fixture returns 200 and persists result."""
    temp_db = tmp_path / "test_analyze_phish.db"
    email_text = (_FIXTURES_DIR / "sample_phishing.eml").read_text(encoding="utf-8")

    with patch.object(settings, "database_path", temp_db):
        app = create_app()
        with TestClient(app) as client:
            resp = client.post(
                "/api/v1/analyze",
                json={"raw_email": email_text},
            )
            assert resp.status_code == 200
            data = resp.json()

            # Confirm schema fields
            assert "id" in data
            assert "analyzed_at" in data
            assert data["verdict"] in {"malicious", "suspicious"}
            assert data["risk_level"] in {"medium", "high", "critical"}
            assert data["risk_score"] > 0
            assert "signals" in data and len(data["signals"]) > 0
            assert "mitre_mappings" in data
            assert "iocs" in data
            assert "summary" in data and "email" in data["summary"]
            assert "recommended_actions" in data and len(data["recommended_actions"]) > 0

            # Confirm database persistence
            persisted = get_investigation_by_id(data["id"], temp_db)
            assert persisted is not None
            assert persisted.id == data["id"]
            assert persisted.risk_score == data["risk_score"]

            # History includes the extracted subject
            history = get_history(limit=10, offset=0, db_path=temp_db)
            assert len(history) == 1
            assert "account has been suspended" in history[0].subject


def test_analyze_valid_url_submission(tmp_path: Path):
    """POST /api/v1/analyze with valid URL submission returns 200 and persists result."""
    temp_db = tmp_path / "test_analyze_url.db"
    test_url = "http://paypa1-secure-login.top/account"

    with patch.object(settings, "database_path", temp_db):
        app = create_app()
        with TestClient(app) as client:
            resp = client.post(
                "/api/v1/analyze",
                json={"url": test_url},
            )
            assert resp.status_code == 200
            data = resp.json()

            assert data["id"] is not None
            assert "URL" in data["summary"]
            assert any(ioc["type"] == "url" for ioc in data["iocs"])

            persisted = get_investigation_by_id(data["id"], temp_db)
            assert persisted is not None

            history = get_history(limit=10, offset=0, db_path=temp_db)
            assert len(history) == 1
            assert history[0].subject == test_url


def test_analyze_rejects_both_email_and_url(tmp_path: Path):
    """POST /api/v1/analyze with both raw_email and url returns HTTP 422."""
    temp_db = tmp_path / "test_both.db"

    with patch.object(settings, "database_path", temp_db):
        app = create_app()
        with TestClient(app) as client:
            resp = client.post(
                "/api/v1/analyze",
                json={
                    "raw_email": "From: test@example.com\nSubject: Test\n\nBody",
                    "url": "https://example.com",
                },
            )
            assert resp.status_code == 422


def test_analyze_rejects_neither_email_nor_url(tmp_path: Path):
    """POST /api/v1/analyze with neither field returns HTTP 422."""
    temp_db = tmp_path / "test_neither.db"

    with patch.object(settings, "database_path", temp_db):
        app = create_app()
        with TestClient(app) as client:
            resp = client.post("/api/v1/analyze", json={})
            assert resp.status_code == 422


def test_analyze_orchestration_error_returns_sanitized_500(tmp_path: Path):
    """OrchestrationError returns HTTP 500 with fixed sanitized detail message."""
    temp_db = tmp_path / "test_orch_err.db"

    with patch.object(settings, "database_path", temp_db):
        app = create_app()
        with TestClient(app) as client:
            mock_orch = MagicMock()
            mock_orch.run.side_effect = OrchestrationError("Secret path /etc/passwd failed!")
            app.state.orchestrator = mock_orch

            resp = client.post(
                "/api/v1/analyze",
                json={"url": "https://example.com"},
            )
            assert resp.status_code == 500
            data = resp.json()
            assert data["detail"] == "An internal error occurred. Check server logs."
            assert "/etc/passwd" not in resp.text

            # Confirm failed run was not persisted
            history = get_history(limit=10, offset=0, db_path=temp_db)
            assert len(history) == 0


def test_analyze_unexpected_error_returns_sanitized_500(tmp_path: Path):
    """Unexpected exceptions return HTTP 500 without leaking stack traces or internal details."""
    temp_db = tmp_path / "test_unexp_err.db"

    with patch.object(settings, "database_path", temp_db):
        app = create_app()
        with TestClient(app) as client:
            mock_orch = MagicMock()
            mock_orch.run.side_effect = RuntimeError("Fatal internal bug in core engine")
            app.state.orchestrator = mock_orch

            resp = client.post(
                "/api/v1/analyze",
                json={"url": "https://example.com"},
            )
            assert resp.status_code == 500
            assert resp.json()["detail"] == "An internal error occurred. Check server logs."
            assert "core engine" not in resp.text


def test_analyze_db_failure_returns_sanitized_500(tmp_path: Path):
    """Database persistence failure returns HTTP 500."""
    temp_db = tmp_path / "test_db_fail.db"

    with patch.object(settings, "database_path", temp_db):
        app = create_app()
        with TestClient(app) as client:
            with patch("app.routes.analyze.save_investigation", side_effect=OSError("Disk full")):
                resp = client.post(
                    "/api/v1/analyze",
                    json={"url": "https://example.com"},
                )
                assert resp.status_code == 500
                assert resp.json()["detail"] == "An internal error occurred. Check server logs."
