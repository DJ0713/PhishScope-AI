"""
Smoke tests for the PhishScope AI meta endpoints.

These tests verify the application starts correctly and that the two
infrastructure endpoints respond as specified before any feature code exists.
"""

from __future__ import annotations

from fastapi.testclient import TestClient


class TestHealthEndpoint:
    """GET /health — liveness probe."""

    def test_returns_200(self, client: TestClient) -> None:
        """The endpoint must return HTTP 200."""
        response = client.get("/health")
        assert response.status_code == 200

    def test_status_is_healthy(self, client: TestClient) -> None:
        """The 'status' field must equal 'healthy'."""
        response = client.get("/health")
        assert response.json()["status"] == "healthy"

    def test_identifies_phishscope_service(self, client: TestClient) -> None:
        """The response must name the PhishScope AI backend."""
        response = client.get("/health")
        body = response.json()
        assert "service" in body
        assert "PhishScope" in body["service"]

    def test_includes_version(self, client: TestClient) -> None:
        """The response must include a non-empty version string."""
        response = client.get("/health")
        version = response.json().get("version", "")
        assert version, "version field must be present and non-empty"

    def test_content_type_is_json(self, client: TestClient) -> None:
        """Response Content-Type must be application/json."""
        response = client.get("/health")
        assert "application/json" in response.headers.get("content-type", "")


class TestRootEndpoint:
    """GET / — service discovery."""

    def test_returns_200(self, client: TestClient) -> None:
        """The root endpoint must return HTTP 200."""
        response = client.get("/")
        assert response.status_code == 200

    def test_identifies_phishscope_service(self, client: TestClient) -> None:
        """The root response must name the PhishScope AI service."""
        response = client.get("/")
        body = response.json()
        assert "service" in body
        assert "PhishScope" in body["service"]

    def test_includes_version(self, client: TestClient) -> None:
        """The root response must include a non-empty version string."""
        response = client.get("/")
        version = response.json().get("version", "")
        assert version, "version field must be present and non-empty"

    def test_content_type_is_json(self, client: TestClient) -> None:
        """Response Content-Type must be application/json."""
        response = client.get("/")
        assert "application/json" in response.headers.get("content-type", "")
