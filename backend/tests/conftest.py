"""
pytest configuration and shared fixtures for the PhishScope AI backend.

Fixtures defined here are available to every test module without an explicit
import — pytest discovers them automatically via conftest.py.
"""

from __future__ import annotations

from collections.abc import Generator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import app

# ── App / HTTP client ─────────────────────────────────────────────────────────


@pytest.fixture(scope="session")
def client() -> Generator[TestClient, None, None]:
    """
    A synchronous FastAPI TestClient that covers the full application stack.

    Scope is 'session' so the app is only constructed once per test run,
    matching how it behaves in production.
    """
    with TestClient(app, raise_server_exceptions=True) as c:
        yield c


# ── Fixture data paths ────────────────────────────────────────────────────────

FIXTURES_DIR = Path(__file__).parent / "fixtures"


@pytest.fixture(scope="session")
def fixtures_dir() -> Path:
    """Absolute path to the tests/fixtures/ directory."""
    FIXTURES_DIR.mkdir(exist_ok=True)
    return FIXTURES_DIR


@pytest.fixture(scope="session")
def sample_eml_path(fixtures_dir: Path) -> Path:
    """
    Path to a minimal benign .eml fixture used to test the email parser.

    The file is created here if it does not exist so the test suite can run
    immediately without manual fixture setup.
    """
    path = fixtures_dir / "sample_benign.eml"
    if not path.exists():
        path.write_text(
            "From: sender@example.com\r\n"
            "To: recipient@example.com\r\n"
            "Subject: Test email\r\n"
            "Date: Mon, 01 Jan 2024 12:00:00 +0000\r\n"
            "Message-ID: <test-001@example.com>\r\n"
            "MIME-Version: 1.0\r\n"
            "Content-Type: text/plain; charset=utf-8\r\n"
            "\r\n"
            "This is a plain-text test email with no suspicious content.\r\n",
            encoding="utf-8",
        )
    return path


@pytest.fixture(scope="session")
def sample_phishing_eml_path(fixtures_dir: Path) -> Path:
    """
    Path to a synthetic phishing .eml fixture for detection module tests.

    Contains known-bad signals: Reply-To mismatch, urgency language,
    a suspicious URL, and a spoofed From address.
    """
    path = fixtures_dir / "sample_phishing.eml"
    if not path.exists():
        path.write_text(
            "From: security@paypa1.com\r\n"
            "To: victim@example.com\r\n"
            "Reply-To: attacker@evil-domain.xyz\r\n"
            "Subject: URGENT: Verify your account immediately\r\n"
            "Date: Mon, 01 Jan 2024 12:00:00 +0000\r\n"
            "Message-ID: <test-002@paypa1.com>\r\n"
            "MIME-Version: 1.0\r\n"
            "Content-Type: text/html; charset=utf-8\r\n"
            "\r\n"
            "<html><body>"
            "<p>Your account has been suspended. Click below immediately to verify:</p>"
            "<a href='http://paypa1-secure.xyz/verify?token=abc123'>Verify Now</a>"
            "</body></html>\r\n",
            encoding="utf-8",
        )
    return path


@pytest.fixture(scope="session")
def sample_raw_eml(sample_eml_path: Path) -> str:
    """Raw text content of the benign sample email."""
    return sample_eml_path.read_text(encoding="utf-8")


@pytest.fixture(scope="session")
def sample_phishing_raw_eml(sample_phishing_eml_path: Path) -> str:
    """Raw text content of the synthetic phishing email."""
    return sample_phishing_eml_path.read_text(encoding="utf-8")


# ── URL fixtures ──────────────────────────────────────────────────────────────


@pytest.fixture
def benign_urls() -> list[str]:
    """A small list of syntactically benign URLs for extractor/scorer tests."""
    return [
        "https://www.example.com/path?q=1",
        "https://docs.python.org/3/library/email.html",
    ]


@pytest.fixture
def suspicious_urls() -> list[str]:
    """URLs with structural red flags (homoglyphs, suspicious TLDs, long subdomains)."""
    return [
        "http://paypa1-secure.xyz/verify?token=abc123",
        "https://arnazon-login.tk/account/suspended",
        "http://192.168.1.1/admin",  # RFC 1918 — should be blocked by SafeFetchProxy
        "https://а" + "pple.com/reset",  # Cyrillic 'а' homoglyph
    ]
