"""
PhishScope AI — FastAPI application entry point.

Start the development server from backend/ with:
    uvicorn app.main:app --reload --port 8000
"""

from __future__ import annotations

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.config import settings

# ── Lifespan ──────────────────────────────────────────────────────────────────


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:  # noqa: ARG001
    """
    Startup / shutdown tasks.

    Startup:
      - Verify the MITRE ATT&CK dataset file exists (warn if absent; don't crash —
        the mapper module handles a missing file gracefully at analysis time).
      - Future: initialise the SQLite schema via app.db.

    Shutdown:
      - Close any open database connections.
    """
    # Startup
    if not settings.mitre_attack_path.exists():
        import warnings

        warnings.warn(
            f"MITRE ATT&CK dataset not found at {settings.mitre_attack_path}. "
            "MITRE mappings will be unavailable until the file is present. "
            "See datasets/README.md for download instructions.",
            stacklevel=1,
        )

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

    # Versioned API router — feature routes will be registered here.
    # from app.routes import analyze, history
    # application.include_router(analyze.router, prefix=settings.api_prefix)
    # application.include_router(history.router, prefix=settings.api_prefix)

    return application


app = create_app()
