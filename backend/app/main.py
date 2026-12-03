"""
PhishScope AI — FastAPI application entry point.

Start the development server from backend/ with:
    uvicorn app.main:app --reload --port 8000
"""

from __future__ import annotations

import logging
import warnings
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware

from agents.orchestrator import Orchestrator
from app.config import settings
from app.db import init_db
from detection.safe_fetch import SafeFetchProxy
from detection.url_extractor import load_homoglyph_map, load_suspicious_tlds
from mitre.loader import load_attack_data

logger = logging.getLogger(__name__)


# ── Dependency Injection ──────────────────────────────────────────────────────


def get_orchestrator(request: Request) -> Orchestrator:
    """
    FastAPI dependency returning the Orchestrator instance from application state.
    """
    return request.app.state.orchestrator


# ── Lifespan ──────────────────────────────────────────────────────────────────


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """
    Startup / shutdown tasks.

    Startup:
      1. Initialize SQLite database schema.
      2. Load MITRE ATT&CK STIX bundle dataset (warn if absent).
      3. Load suspicious TLD list (warn if absent).
      4. Load homoglyph map (warn if absent).
      5. Instantiate SafeFetchProxy if approved_ti_hosts is configured.
      6. Instantiate Orchestrator and store on app.state.

    Shutdown:
      - Clean up any open resources.
    """
    # 1. Initialize SQLite database schema
    init_db(settings.database_path)

    # 2. Load MITRE ATT&CK data
    if not settings.mitre_attack_path.exists():
        warnings.warn(
            f"MITRE ATT&CK dataset not found at {settings.mitre_attack_path}. "
            "MITRE mappings will be unavailable until the file is present. "
            "See datasets/README.md for download instructions.",
            stacklevel=1,
        )
        attack_data = {}
    else:
        attack_data = load_attack_data(settings.mitre_attack_path)

    # 3. Load Suspicious TLDs
    if not settings.suspicious_tlds_path.exists():
        warnings.warn(
            f"Suspicious TLD dataset not found at {settings.suspicious_tlds_path}. "
            "High-risk TLD detection will be inactive.",
            stacklevel=1,
        )
        tld_list = frozenset()
    else:
        tld_list = load_suspicious_tlds(settings.suspicious_tlds_path)

    # 4. Load Homoglyph Map
    if not settings.homoglyph_map_path.exists():
        warnings.warn(
            f"Homoglyph map not found at {settings.homoglyph_map_path}. "
            "Homoglyph domain detection will be inactive.",
            stacklevel=1,
        )
        homoglyph_map = {}
    else:
        homoglyph_map = load_homoglyph_map(settings.homoglyph_map_path)

    # 5. Instantiate SafeFetchProxy if approved hosts or TI providers are configured
    approved_hosts = set(settings.approved_ti_hosts)
    if settings.google_safe_browsing_api_key:
        approved_hosts.add("safebrowsing.googleapis.com")
    if settings.urlhaus_auth_key:
        approved_hosts.add("urlhaus-api.abuse.ch")
    if settings.phishtank_api_key:
        approved_hosts.add("checkurl.phishtank.com")

    safe_fetch_proxy: SafeFetchProxy | None = None
    if approved_hosts:
        safe_fetch_proxy = SafeFetchProxy(
            approved_hosts=frozenset(approved_hosts),
            timeout_seconds=settings.safe_fetch_timeout_seconds,
            max_redirects=settings.safe_fetch_max_redirects,
        )

    # 6. Instantiate Orchestrator
    orchestrator = Orchestrator(
        attack_data=attack_data,
        tld_list=tld_list,
        homoglyph_map=homoglyph_map,
        safe_fetch_proxy=safe_fetch_proxy,
        google_safe_browsing_api_key=settings.google_safe_browsing_api_key,
        urlhaus_auth_key=settings.urlhaus_auth_key,
        phishtank_api_key=settings.phishtank_api_key,
        openphish_enabled=settings.openphish_enabled,
        openphish_feed_path=settings.openphish_feed_path,
    )

    # Store on app.state
    app.state.db_path = settings.database_path
    app.state.attack_data = attack_data
    app.state.tld_list = tld_list
    app.state.homoglyph_map = homoglyph_map
    app.state.safe_fetch_proxy = safe_fetch_proxy
    app.state.orchestrator = orchestrator

    yield

    # Shutdown — nothing to clean up yet.


# ── Application factory ───────────────────────────────────────────────────────


def create_app() -> FastAPI:
    application = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description=(
            "Agentic phishing investigation and threat intelligence platform. "
            "Accepts raw email samples and URLs, returns evidence-backed threat reports "
            "mapped to MITRE ATT&CK."
        ),
        # Disable automatic /docs and /redoc in production
        docs_url="/docs" if settings.debug else None,
        redoc_url="/redoc" if settings.debug else None,
        openapi_url="/openapi.json" if settings.debug else None,
        lifespan=lifespan,
    )

    # ── CORS ──────────────────────────────────────────────────────────────────
    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type", "Accept"],
    )

    # ── Routes ────────────────────────────────────────────────────────────────
    # Both endpoints live outside the versioned prefix so infrastructure probes
    # and browsers can reach them without knowing the API version.

    @application.get("/", tags=["meta"])
    async def root() -> dict[str, str]:
        """Root endpoint. Returns service identity for quick discovery."""
        return {
            "service": settings.app_name,
            "version": settings.app_version,
            "docs": "/docs" if settings.debug else "disabled (set DEBUG=true to enable)",
        }

    @application.get("/health", tags=["meta"])
    async def health() -> dict[str, str]:
        """Liveness probe. Returns 200 when the server is running."""
        return {
            "status": "healthy",
            "service": settings.app_name,
            "version": settings.app_version,
        }

    # Versioned API router — feature routes
    from app.routes import analyze, history

    application.include_router(analyze.router, prefix=settings.api_prefix)
    application.include_router(history.router, prefix=settings.api_prefix)

    return application


app = create_app()
