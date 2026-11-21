"""
Unit and lifecycle tests for FastAPI lifespan and dependency injection (Task 21).
"""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

from fastapi import Depends
from fastapi.testclient import TestClient

from agents.orchestrator import Orchestrator
from app.config import settings
from app.main import create_app, get_orchestrator
from detection.safe_fetch import SafeFetchProxy


def test_lifespan_initializes_app_state_and_database(tmp_path: Path):
    """Test full lifespan startup: DB init, app.state population, and cleanup."""
    temp_db = tmp_path / "lifecycle.db"

    with patch.object(settings, "database_path", temp_db):
        app = create_app()
        with TestClient(app) as client:
            assert temp_db.exists()
            assert hasattr(app.state, "orchestrator")
            assert isinstance(app.state.orchestrator, Orchestrator)
            assert hasattr(app.state, "attack_data")
            assert hasattr(app.state, "tld_list")
            assert hasattr(app.state, "homoglyph_map")
            assert hasattr(app.state, "safe_fetch_proxy")

            # Health endpoint still works
            resp = client.get("/health")
            assert resp.status_code == 200
            assert resp.json()["status"] == "healthy"


def test_get_orchestrator_dependency(tmp_path: Path):
    """Test get_orchestrator FastAPI dependency injection."""
    temp_db = tmp_path / "dep.db"

    with patch.object(settings, "database_path", temp_db):
        app = create_app()

        @app.get("/test-dep")
        def route_test_dep(orchestrator: Orchestrator = Depends(get_orchestrator)):
            return {"orchestrator_type": type(orchestrator).__name__}

        with TestClient(app) as client:
            resp = client.get("/test-dep")
            assert resp.status_code == 200
            assert resp.json()["orchestrator_type"] == "Orchestrator"


def test_lifespan_safe_fetch_proxy_none_when_no_approved_hosts(tmp_path: Path):
    """When approved_ti_hosts is empty, SafeFetchProxy is None and Orchestrator receives None."""
    temp_db = tmp_path / "no_hosts.db"

    with (
        patch.object(settings, "database_path", temp_db),
        patch.object(settings, "approved_ti_hosts", frozenset()),
    ):
        app = create_app()
        with TestClient(app):
            assert app.state.safe_fetch_proxy is None
            assert app.state.orchestrator._safe_fetch_proxy is None


def test_lifespan_safe_fetch_proxy_instantiated_when_approved_hosts_configured(tmp_path: Path):
    """When approved_ti_hosts is configured, SafeFetchProxy is instantiated and injected."""
    temp_db = tmp_path / "with_hosts.db"
    hosts = frozenset({"api.virustotal.com", "api.abuseipdb.com"})

    with (
        patch.object(settings, "database_path", temp_db),
        patch.object(settings, "approved_ti_hosts", hosts),
    ):
        app = create_app()
        with TestClient(app):
            assert app.state.safe_fetch_proxy is not None
            assert isinstance(app.state.safe_fetch_proxy, SafeFetchProxy)
            assert app.state.safe_fetch_proxy.approved_hosts == hosts
            assert app.state.orchestrator._safe_fetch_proxy is app.state.safe_fetch_proxy


def test_lifespan_handles_missing_optional_datasets_gracefully(tmp_path: Path):
    """Missing datasets emit warnings but app starts up with empty structures."""
    temp_db = tmp_path / "missing_datasets.db"
    missing_mitre = tmp_path / "missing_mitre.json"
    missing_tlds = tmp_path / "missing_tlds.txt"
    missing_homoglyphs = tmp_path / "missing_homoglyphs.json"

    with (
        patch.object(settings, "database_path", temp_db),
        patch.object(settings, "mitre_attack_path", missing_mitre),
        patch.object(settings, "suspicious_tlds_path", missing_tlds),
        patch.object(settings, "homoglyph_map_path", missing_homoglyphs),
    ):
        app = create_app()
        with TestClient(app) as client:
            assert app.state.attack_data == {}
            assert app.state.tld_list == frozenset()
            assert app.state.homoglyph_map == {}
            assert isinstance(app.state.orchestrator, Orchestrator)

            resp = client.get("/health")
            assert resp.status_code == 200


def test_lifespan_loads_real_or_synthetic_datasets(tmp_path: Path):
    """When dataset files exist, their contents are loaded and passed to Orchestrator."""
    temp_db = tmp_path / "real_datasets.db"
    mitre_file = tmp_path / "test_mitre.json"
    tld_file = tmp_path / "test_tlds.txt"
    hg_file = tmp_path / "test_hg.json"

    stix_bundle = {
        "type": "bundle",
        "objects": [
            {
                "type": "attack-pattern",
                "name": "Spearphishing Link",
                "external_references": [
                    {"source_name": "mitre-attack", "external_id": "T1566.002"}
                ],
            }
        ],
    }
    mitre_file.write_text(json.dumps(stix_bundle), encoding="utf-8")
    tld_file.write_text("xyz\ntop\n", encoding="utf-8")
    hg_file.write_text(json.dumps({"1": "l"}), encoding="utf-8")

    with (
        patch.object(settings, "database_path", temp_db),
        patch.object(settings, "mitre_attack_path", mitre_file),
        patch.object(settings, "suspicious_tlds_path", tld_file),
        patch.object(settings, "homoglyph_map_path", hg_file),
    ):
        app = create_app()
        with TestClient(app):
            assert "T1566.002" in app.state.attack_data
            assert "xyz" in app.state.tld_list
            assert "top" in app.state.tld_list
            assert app.state.homoglyph_map == {"1": "l"}
            assert app.state.orchestrator._attack_data == app.state.attack_data
            assert app.state.orchestrator._tld_list == app.state.tld_list
            assert app.state.orchestrator._homoglyph_map == app.state.homoglyph_map
