"""
End-to-end API integration tests (Task 24).

Validates the full application stack from HTTP requests to database persistence,
history retrieval, and error handling without live external network calls.
"""

from __future__ import annotations

import uuid
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from agents.orchestrator import OrchestrationError
from app.config import settings
from app.db import get_investigation_by_id
from app.main import create_app

_FIXTURES_DIR = Path(__file__).parent / "fixtures"


@pytest.fixture
def clean_app(tmp_path: Path):
    """
    Constructs a fresh FastAPI application with a dedicated temporary SQLite DB.
    Ensures tests are strictly isolated and persistent across requests.
    """
    temp_db = tmp_path / "integration_test.db"
    with patch.object(settings, "database_path", temp_db):
        app = create_app()
        with TestClient(app) as client:
            yield client, temp_db


def test_api_phishing_email_e2e(clean_app):
    """
    Task 24.1: POST /api/v1/analyze with valid phishing email fixture returns 200
    and an InvestigationResult JSON containing verdict, risk_level, and valid fields.
    """
    client, db_path = clean_app
    email_text = (_FIXTURES_DIR / "sample_phishing.eml").read_text(encoding="utf-8")

    response = client.post("/api/v1/analyze", json={"raw_email": email_text})
    assert response.status_code == 200
    data = response.json()

    # Core required fields
    assert "id" in data
    assert "analyzed_at" in data
    assert "verdict" in data and data["verdict"] in {"malicious", "suspicious"}
    assert "risk_level" in data and data["risk_level"] in {"medium", "high", "critical"}
    assert "confidence" in data
    assert "risk_score" in data and data["risk_score"] > 0
    assert "signals" in data and len(data["signals"]) > 0
    assert "mitre_mappings" in data
    assert "iocs" in data and len(data["iocs"]) > 0
    assert "summary" in data and "email" in data["summary"]
    assert "recommended_actions" in data and len(data["recommended_actions"]) > 0

    # Ensure result is persisted in the database
    persisted = get_investigation_by_id(data["id"], db_path)
    assert persisted is not None
    assert persisted.id == data["id"]
    assert persisted.verdict == data["verdict"]
    assert persisted.risk_level == data["risk_level"]
    assert persisted.risk_score == data["risk_score"]


def test_api_benign_email_e2e(clean_app):
    """Submit a benign email and confirm clean verdict and persistence."""
    client, db_path = clean_app
    email_text = (_FIXTURES_DIR / "sample_benign.eml").read_text(encoding="utf-8")

    response = client.post("/api/v1/analyze", json={"raw_email": email_text})
    assert response.status_code == 200
    data = response.json()

    assert data["verdict"] in {"benign", "inconclusive", "suspicious"}
    assert data["risk_level"] in {"low", "medium"}
    assert data["risk_score"] >= 0
    assert len(data["recommended_actions"]) > 0

    # Confirm persistence
    persisted = get_investigation_by_id(data["id"], db_path)
    assert persisted is not None
    assert persisted.id == data["id"]


def test_api_suspicious_url_e2e(clean_app):
    """Submit a suspicious URL and verify its response and persistence."""
    client, db_path = clean_app
    url_target = "http://paypa1-account-update.top/login"

    response = client.post("/api/v1/analyze", json={"url": url_target})
    assert response.status_code == 200
    data = response.json()

    assert data["risk_score"] > 0
    assert "URL" in data["summary"]
    assert any(ioc["type"] == "url" and url_target in ioc["value"] for ioc in data["iocs"])

    persisted = get_investigation_by_id(data["id"], db_path)
    assert persisted is not None
    assert persisted.id == data["id"]


def test_api_rejects_both_fields(clean_app):
    """Task 24.2: POST /api/v1/analyze with both fields returns 422."""
    client, _ = clean_app
    response = client.post(
        "/api/v1/analyze",
        json={
            "raw_email": "From: a@b.com\nSubject: S\n\nBody",
            "url": "https://example.com",
        },
    )
    assert response.status_code == 422


def test_api_rejects_neither_field(clean_app):
    """Task 24.3: POST /api/v1/analyze with neither field returns 422."""
    client, _ = clean_app
    response = client.post("/api/v1/analyze", json={})
    assert response.status_code == 422


def test_api_rejects_oversized_input(clean_app):
    """
    Task 24.4: POST /api/v1/analyze with oversized input returns 422.
    Tests oversized email (> 10 MB) and oversized URL (> 2048 chars).
    """
    client, _ = clean_app

    # Oversized URL (> 2048 chars)
    long_url = "https://example.com/" + "a" * 2050
    resp_url = client.post("/api/v1/analyze", json={"url": long_url})
    assert resp_url.status_code == 422

    # Oversized Email (> 10 MB)
    oversized_email = "From: attacker@evil.com\nSubject: Huge\n\n" + (
        "x" * (10 * 1024 * 1024 + 100)
    )
    resp_email = client.post("/api/v1/analyze", json={"raw_email": oversized_email})
    assert resp_email.status_code == 422


def test_api_history_empty_and_populated_lifecycle(clean_app):
    """
    Task 24.5: GET /api/v1/history returns 200 and a list (empty initially,
    then populated after submissions with pagination and ordering).
    """
    client, _ = clean_app

    # Initially empty
    resp_empty = client.get("/api/v1/history")
    assert resp_empty.status_code == 200
    assert resp_empty.json() == []

    # Submit two distinct analyses
    r1 = client.post("/api/v1/analyze", json={"url": "https://first-test.com"})
    assert r1.status_code == 200
    id1 = r1.json()["id"]

    r2 = client.post("/api/v1/analyze", json={"url": "https://second-test.com"})
    assert r2.status_code == 200
    id2 = r2.json()["id"]

    # History should contain 2 items, ordered newest-first (id2, then id1)
    resp_hist = client.get("/api/v1/history")
    assert resp_hist.status_code == 200
    items = resp_hist.json()
    assert len(items) == 2
    assert items[0]["id"] == id2
    assert items[1]["id"] == id1
    assert "verdict" in items[0]
    assert "risk_level" in items[0]
    assert "subject" in items[0]

    # Test pagination: limit=1, offset=1
    p_resp = client.get("/api/v1/history?limit=1&offset=1")
    assert p_resp.status_code == 200
    p_items = p_resp.json()
    assert len(p_items) == 1
    assert p_items[0]["id"] == id1


def test_api_get_history_by_id_round_trip(clean_app):
    """
    Confirm GET /api/v1/history/{id} retrieves the complete InvestigationResult
    preserving signals, IOCs, MITRE mappings, and summary.
    """
    client, _ = clean_app
    email_text = (_FIXTURES_DIR / "sample_phishing.eml").read_text(encoding="utf-8")

    sub_resp = client.post("/api/v1/analyze", json={"raw_email": email_text})
    assert sub_resp.status_code == 200
    sub_data = sub_resp.json()
    inv_id = sub_data["id"]

    get_resp = client.get(f"/api/v1/history/{inv_id}")
    assert get_resp.status_code == 200
    get_data = get_resp.json()

    # Verify deep preservation of complex nested schemas
    assert get_data["id"] == inv_id
    assert get_data["verdict"] == sub_data["verdict"]
    assert get_data["risk_level"] == sub_data["risk_level"]
    assert get_data["risk_score"] == sub_data["risk_score"]
    assert get_data["confidence"] == sub_data["confidence"]
    assert get_data["signals"] == sub_data["signals"]
    assert get_data["mitre_mappings"] == sub_data["mitre_mappings"]
    assert get_data["iocs"] == sub_data["iocs"]
    assert get_data["summary"] == sub_data["summary"]
    assert get_data["recommended_actions"] == sub_data["recommended_actions"]


def test_api_get_history_unknown_id_returns_404(clean_app):
    """Task 24.6: GET /api/v1/history/{unknown_id} returns 404."""
    client, _ = clean_app
    unknown_id = str(uuid.uuid4())
    response = client.get(f"/api/v1/history/{unknown_id}")
    assert response.status_code == 404
    assert f"Investigation with ID '{unknown_id}' was not found" in response.json()["detail"]


def test_api_orchestration_failure_does_not_persist(clean_app):
    """
    Confirm orchestration failures return sanitized HTTP 500 and are never persisted in history.
    """
    client, client_app = clean_app

    # Access current app instance from client
    mock_orch = MagicMock()
    mock_orch.run.side_effect = OrchestrationError("Internal processing node failed")
    client.app.state.orchestrator = mock_orch

    resp = client.post("/api/v1/analyze", json={"url": "https://test-fail.com"})
    assert resp.status_code == 500
    assert resp.json()["detail"] == "An internal error occurred. Check server logs."
    assert "Internal processing node" not in resp.text

    # Verify history is still empty (failed analysis not persisted)
    hist_resp = client.get("/api/v1/history")
    assert hist_resp.status_code == 200
    assert hist_resp.json() == []


def test_api_health_endpoint_preserved(clean_app):
    """Verify infrastructure meta endpoints /health and / continue functioning."""
    client, _ = clean_app

    h_resp = client.get("/health")
    assert h_resp.status_code == 200
    assert h_resp.json()["status"] == "healthy"

    r_resp = client.get("/")
    assert r_resp.status_code == 200
    assert "service" in r_resp.json()
