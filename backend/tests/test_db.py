"""
Unit tests for app/db.py (Task 20 — SQLite Database Layer).

Tests database initialization, parameterized inserts, history pagination,
single investigation retrieval, and JSON round-trip fidelity using both
in-memory and temporary file databases.
"""

from __future__ import annotations

import sqlite3
import uuid
from datetime import UTC, datetime
from pathlib import Path

from app.db import (
    get_history,
    get_investigation_by_id,
    init_db,
    save_investigation,
)
from app.schemas import (
    HistoryEntry,
    InvestigationResult,
    Ioc,
    MitreMapping,
    Signal,
)


def _make_sample_result(
    result_id: str | None = None,
    verdict: str = "malicious",
    risk_level: str = "critical",
    risk_score: int = 85,
    timestamp: str | None = None,
) -> InvestigationResult:
    return InvestigationResult(
        id=result_id or str(uuid.uuid4()),
        analyzed_at=timestamp or datetime.now(UTC).isoformat(),
        verdict=verdict,  # type: ignore[arg-type]
        risk_level=risk_level,  # type: ignore[arg-type]
        confidence="high",
        risk_score=risk_score,
        signals=[
            Signal(
                id="SIG_HOMOGLYPH",
                label="Homoglyph domain",
                weight=30,
                evidence="paypa1.com",
            ),
            Signal(
                id="SIG_URGENCY",
                label="Urgent language",
                weight=15,
                evidence="Immediate action required",
            ),
        ],
        mitre_mappings=[
            MitreMapping(
                technique_id="T1566.002",
                technique_name="Spearphishing Link",
                tactic="Initial Access",
                evidence="SIG_HOMOGLYPH",
            )
        ],
        iocs=[
            Ioc(type="domain", value="paypa1.com"),
            Ioc(type="url", value="https://paypa1.com/login"),
        ],
        summary="Investigation concluded with malicious verdict and critical risk level.",
        recommended_actions=[
            "Quarantine email",
            "Block sender domain",
            "Report to security team",
        ],
    )


def test_init_db_creates_table_and_index(tmp_path: Path):
    """Verify init_db creates the investigations table with expected schema and index."""
    db_file = tmp_path / "test.db"
    init_db(db_file)

    conn = sqlite3.connect(str(db_file))
    cursor = conn.cursor()

    # Check table existence
    cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='investigations'")
    assert cursor.fetchone() is not None

    # Check columns
    cursor.execute("PRAGMA table_info(investigations)")
    columns = {row[1]: row[2] for row in cursor.fetchall()}
    expected_cols = {
        "id": "TEXT",
        "analyzed_at": "TEXT",
        "verdict": "TEXT",
        "risk_level": "TEXT",
        "risk_score": "INTEGER",
        "confidence": "TEXT",
        "ioc_count": "INTEGER",
        "subject": "TEXT",
        "result_json": "TEXT",
    }
    for col, col_type in expected_cols.items():
        assert col in columns
        assert columns[col] == col_type

    # Check index
    cursor.execute(
        "SELECT name FROM sqlite_master "
        "WHERE type='index' AND name='idx_investigations_analyzed_at'"
    )
    assert cursor.fetchone() is not None
    conn.close()


def test_save_and_retrieve_investigation_round_trip(tmp_path: Path):
    """Verify save_investigation and get_investigation_by_id preserve all fields."""
    db_file = tmp_path / "test_roundtrip.db"
    init_db(db_file)

    sample = _make_sample_result()
    subject = "URGENT: Verify your account"

    save_investigation(sample, subject, db_file)

    retrieved = get_investigation_by_id(sample.id, db_file)
    assert retrieved is not None
    assert isinstance(retrieved, InvestigationResult)

    # Assert deep field equality
    assert retrieved.id == sample.id
    assert retrieved.analyzed_at == sample.analyzed_at
    assert retrieved.verdict == sample.verdict
    assert retrieved.risk_level == sample.risk_level
    assert retrieved.confidence == sample.confidence
    assert retrieved.risk_score == sample.risk_score
    assert retrieved.summary == sample.summary
    assert retrieved.recommended_actions == sample.recommended_actions

    # Signals
    assert len(retrieved.signals) == len(sample.signals)
    for s_orig, s_ret in zip(sample.signals, retrieved.signals, strict=True):
        assert s_ret.id == s_orig.id
        assert s_ret.label == s_orig.label
        assert s_ret.weight == s_orig.weight
        assert s_ret.evidence == s_orig.evidence

    # Mitre mappings
    assert len(retrieved.mitre_mappings) == len(sample.mitre_mappings)
    for m_orig, m_ret in zip(sample.mitre_mappings, retrieved.mitre_mappings, strict=True):
        assert m_ret.technique_id == m_orig.technique_id
        assert m_ret.technique_name == m_orig.technique_name
        assert m_ret.tactic == m_orig.tactic
        assert m_ret.evidence == m_orig.evidence

    # IOCs
    assert len(retrieved.iocs) == len(sample.iocs)
    for i_orig, i_ret in zip(sample.iocs, retrieved.iocs, strict=True):
        assert i_ret.type == i_orig.type
        assert i_ret.value == i_orig.value


def test_get_investigation_by_id_missing_returns_none(tmp_path: Path):
    """Verify get_investigation_by_id returns None when ID does not exist."""
    db_file = tmp_path / "test_missing.db"
    init_db(db_file)

    assert get_investigation_by_id("non-existent-uuid", db_file) is None


def test_get_history_ordering_and_pagination(tmp_path: Path):
    """Verify get_history orders by analyzed_at DESC and honors limit/offset."""
    db_file = tmp_path / "test_history.db"
    init_db(db_file)

    # Insert 3 records with distinct timestamps
    r1 = _make_sample_result(timestamp="2024-01-01T10:00:00Z", risk_score=10, verdict="benign")
    r2 = _make_sample_result(timestamp="2024-01-02T10:00:00Z", risk_score=50, verdict="suspicious")
    r3 = _make_sample_result(timestamp="2024-01-03T10:00:00Z", risk_score=90, verdict="malicious")

    save_investigation(r1, "Subject 1", db_file)
    save_investigation(r2, "Subject 2", db_file)
    save_investigation(r3, "Subject 3", db_file)

    # Fetch all
    history = get_history(limit=10, offset=0, db_path=db_file)
    assert len(history) == 3
    assert all(isinstance(h, HistoryEntry) for h in history)
    # DESC order: r3, r2, r1
    assert [h.id for h in history] == [r3.id, r2.id, r1.id]
    assert [h.verdict for h in history] == ["malicious", "suspicious", "benign"]
    assert [h.subject for h in history] == ["Subject 3", "Subject 2", "Subject 1"]

    # Pagination: limit=1, offset=1 -> should be r2
    page2 = get_history(limit=1, offset=1, db_path=db_file)
    assert len(page2) == 1
    assert page2[0].id == r2.id


def test_get_history_empty(tmp_path: Path):
    """Verify get_history on empty database returns empty list."""
    db_file = tmp_path / "test_empty.db"
    init_db(db_file)

    history = get_history(limit=10, offset=0, db_path=db_file)
    assert history == []


def test_in_memory_connection_isolation():
    """Verify isolated in-memory database connection operations."""
    conn = sqlite3.connect(":memory:")
    try:
        init_db(conn)
        sample = _make_sample_result()
        save_investigation(sample, "In-Memory Subject", conn)

        retrieved = get_investigation_by_id(sample.id, conn)
        assert retrieved is not None
        assert retrieved.id == sample.id

        history = get_history(limit=10, offset=0, db_path=conn)
        assert len(history) == 1
        assert history[0].subject == "In-Memory Subject"
    finally:
        conn.close()


def test_parameterized_queries_prevent_injection(tmp_path: Path):
    """
    Verify parameterized queries safely handle malicious/unusual strings without SQL injection.
    """
    db_file = tmp_path / "test_injection.db"
    init_db(db_file)

    injection_subject = "Hello'); DROP TABLE investigations; --"
    sample = _make_sample_result()

    save_investigation(sample, injection_subject, db_file)

    # Confirm table still exists and data was stored verbatim
    history = get_history(limit=10, offset=0, db_path=db_file)
    assert len(history) == 1
    assert history[0].subject == injection_subject

    retrieved = get_investigation_by_id(sample.id, db_file)
    assert retrieved is not None
