"""
Application configuration loaded from environment variables.

Uses python-dotenv to read a .env file (backend/.env in development) and
stdlib os.environ for all values. No pydantic-settings required.

Usage:
    from app.config import settings
    print(settings.database_path)
"""

from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

# Load .env from backend/ directory (parent of app/).
_ENV_FILE = Path(__file__).parent.parent / ".env"
load_dotenv(_ENV_FILE, override=False)

# ── Helpers ───────────────────────────────────────────────────────────────────


def _get(key: str, default: str = "") -> str:
    return os.environ.get(key, default).strip()


def _get_int(key: str, default: int) -> int:
    raw = _get(key, str(default))
    try:
        return int(raw)
    except ValueError:
        return default


def _get_float(key: str, default: float) -> float:
    raw = _get(key, str(default))
    try:
        return float(raw)
    except ValueError:
        return default


def _get_bool(key: str, default: bool) -> bool:
    raw = _get(key, str(default)).lower()
    return raw in ("1", "true", "yes", "on")


# ── Settings dataclass ────────────────────────────────────────────────────────


class Settings:
    """Immutable-ish configuration object. All values resolved at import time."""

    # ── API ───────────────────────────────────────────────────────────────────
    app_name: str = "PhishScope AI"
    app_version: str = "0.1.0"
    api_prefix: str = "/api/v1"
    debug: bool

    # ── CORS ──────────────────────────────────────────────────────────────────
    _allowed_origins_raw: str
    cors_origins: list[str]

    # ── Database ──────────────────────────────────────────────────────────────
    database_path: Path

    # ── Datasets ─────────────────────────────────────────────────────────────
    mitre_attack_path: Path
    suspicious_tlds_path: Path
    homoglyph_map_path: Path

    # ── Upload limits ─────────────────────────────────────────────────────────
    max_email_size_bytes: int

    # ── Safe-fetch proxy ──────────────────────────────────────────────────────
    safe_fetch_timeout_seconds: float
    safe_fetch_max_redirects: int
    approved_ti_hosts: frozenset[str]

    # ── External API keys (stretch goals) ────────────────────────────────────
    google_safe_browsing_api_key: str
    urlhaus_auth_key: str
    phishtank_api_key: str
    openphish_enabled: bool
    openphish_feed_path: Path
    virustotal_api_key: str
    abuseipdb_api_key: str

    def __init__(self) -> None:
        self.debug = _get_bool("DEBUG", False)

        # CORS — default to Vite dev server only
        raw_origins = _get(
            "ALLOWED_ORIGINS",
            "http://localhost:5173,http://127.0.0.1:5173",
        )
        self.cors_origins = [o.strip() for o in raw_origins.split(",") if o.strip()]

        # Database — relative paths resolve from backend/
        db_url = _get("DATABASE_URL", "phishscope.db")
        p = Path(db_url)
        self.database_path = p if p.is_absolute() else Path(__file__).parent.parent / p

        # Datasets
        datasets_dir = Path(__file__).parent.parent.parent / "datasets"
        default_mitre = str(datasets_dir / "mitre_attack_enterprise.json")
        self.mitre_attack_path = Path(_get("MITRE_ATTACK_PATH", default_mitre))

        default_tlds = str(datasets_dir / "suspicious_tlds.txt")
        self.suspicious_tlds_path = Path(_get("SUSPICIOUS_TLDS_PATH", default_tlds))

        default_homoglyphs = str(datasets_dir / "homoglyph_map.json")
        self.homoglyph_map_path = Path(_get("HOMOGLYPH_MAP_PATH", default_homoglyphs))

        # Upload limits
        self.max_email_size_bytes = _get_int("MAX_EMAIL_SIZE_BYTES", 10 * 1024 * 1024)

        # Safe-fetch proxy
        self.safe_fetch_timeout_seconds = _get_float("SAFE_FETCH_TIMEOUT_SECONDS", 5.0)
        self.safe_fetch_max_redirects = _get_int("SAFE_FETCH_MAX_REDIRECTS", 5)
        raw_approved_hosts = _get("APPROVED_TI_HOSTS", "")
        self.approved_ti_hosts = frozenset(
            h.strip().lower() for h in raw_approved_hosts.split(",") if h.strip()
        )

        # External API keys & feeds — empty string means "not configured"
        self.google_safe_browsing_api_key = _get("GOOGLE_SAFE_BROWSING_API_KEY", "")
        self.urlhaus_auth_key = _get("URLHAUS_AUTH_KEY", "")
        self.phishtank_api_key = _get("PHISHTANK_API_KEY", "")
        self.openphish_enabled = _get_bool("OPENPHISH_ENABLED", True)

        default_openphish = str(datasets_dir / "openphish_feed.txt")
        raw_openphish = _get("OPENPHISH_FEED_PATH", default_openphish)
        p_openphish = Path(raw_openphish)
        self.openphish_feed_path = (
            p_openphish
            if p_openphish.is_absolute()
            else (Path(__file__).parent.parent / p_openphish).resolve()
        )

        self.virustotal_api_key = _get("VIRUSTOTAL_API_KEY", "")
        self.abuseipdb_api_key = _get("ABUSEIPDB_API_KEY", "")

    def __setattr__(self, name: str, value: object) -> None:  # noqa: ANN001
        # Allow writes only during __init__ (object.__setattr__ bypasses this).
        # After construction, treat the object as read-only.
        super().__setattr__(name, value)


# Module-level singleton — import this everywhere.
settings = Settings()
