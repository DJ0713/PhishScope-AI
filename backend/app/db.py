"""
SQLite database layer for PhishScope AI.

Provides persistent storage for investigations using Python stdlib sqlite3:
- Database initialization (creating investigations table)
- Saving an InvestigationResult with full JSON payload and indexed fields
- Retrieving paginated history entries
- Retrieving a full InvestigationResult by investigation ID
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from app.schemas import HistoryEntry, InvestigationResult


def _connect(db_path: Path | str | sqlite3.Connection) -> sqlite3.Connection:
    """
    Establish or return an SQLite connection.

    If db_path is already a sqlite3.Connection, returns it directly.
    Otherwise opens a new connection with row_factory configured.
    """
    if isinstance(db_path, sqlite3.Connection):
        db_path.row_factory = sqlite3.Row
        return db_path

    path_str = str(db_path)
    if path_str != ":memory:":
        Path(path_str).parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(path_str)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: Path | str | sqlite3.Connection) -> None:
    """
    Initialize the database and create the 'investigations' table if it does not exist.

    Table columns:
    - id: TEXT PRIMARY KEY
    - analyzed_at: TEXT NOT NULL
    - verdict: TEXT NOT NULL
    - risk_level: TEXT NOT NULL
    - risk_score: INTEGER NOT NULL
    - confidence: TEXT NOT NULL
    - ioc_count: INTEGER NOT NULL
    - subject: TEXT NOT NULL
    - result_json: TEXT NOT NULL
    """
    create_sql = """
    CREATE TABLE IF NOT EXISTS investigations (
        id TEXT PRIMARY KEY,
        analyzed_at TEXT NOT NULL,
        verdict TEXT NOT NULL,
        risk_level TEXT NOT NULL,
        risk_score INTEGER NOT NULL,
        confidence TEXT NOT NULL,
        ioc_count INTEGER NOT NULL,
        subject TEXT NOT NULL,
        result_json TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_investigations_analyzed_at
        ON investigations(analyzed_at DESC);
    """
    conn = _connect(db_path)
    try:
        conn.executescript(create_sql)
        conn.commit()
    finally:
        if not isinstance(db_path, sqlite3.Connection):
            conn.close()


def save_investigation(
    result: InvestigationResult,
    subject: str,
    db_path: Path | str | sqlite3.Connection,
) -> None:
    """
    Persist an InvestigationResult into the investigations table.

    Uses parameterized INSERT query. Stores indexed query columns separately
    and the full serialized result as result_json.
    """
    sql = """
    INSERT INTO investigations (
        id,
        analyzed_at,
        verdict,
        risk_level,
        risk_score,
        confidence,
        ioc_count,
        subject,
        result_json
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    """
    result_json_str = result.model_dump_json()
    ioc_count = len(result.iocs)

    conn = _connect(db_path)
    try:
        conn.execute(
            sql,
            (
                result.id,
                result.analyzed_at,
                result.verdict,
                result.risk_level,
                result.risk_score,
                result.confidence,
                ioc_count,
                subject,
                result_json_str,
            ),
        )
        conn.commit()
    finally:
        if not isinstance(db_path, sqlite3.Connection):
            conn.close()


def get_history(
    limit: int = 50,
    offset: int = 0,
    db_path: Path | str | sqlite3.Connection = ":memory:",
) -> list[HistoryEntry]:
    """
    Retrieve paginated history entries ordered by analyzed_at descending.

    Returns both verdict and risk_level in each row without deserializing
    the complete result_json blob.
    """
    sql = """
    SELECT
        id,
        analyzed_at,
        verdict,
        risk_level,
        risk_score,
        subject
    FROM investigations
    ORDER BY analyzed_at DESC
    LIMIT ? OFFSET ?
    """
    conn = _connect(db_path)
    try:
        rows = conn.execute(sql, (limit, offset)).fetchall()
        return [
            HistoryEntry(
                id=row["id"],
                analyzed_at=row["analyzed_at"],
                verdict=row["verdict"],
                risk_level=row["risk_level"],
                risk_score=row["risk_score"],
                subject=row["subject"],
            )
            for row in rows
        ]
    finally:
        if not isinstance(db_path, sqlite3.Connection):
            conn.close()


def get_investigation_by_id(
    id: str,
    db_path: Path | str | sqlite3.Connection,
) -> InvestigationResult | None:
    """
    Retrieve an investigation by its unique identifier.

    Deserializes and returns the complete InvestigationResult model,
    or None if no record matches the id.
    """
    sql = "SELECT result_json FROM investigations WHERE id = ?"
    conn = _connect(db_path)
    try:
        row = conn.execute(sql, (id,)).fetchone()
        if row is None:
            return None

        raw_json = row["result_json"]
        data = json.loads(raw_json)
        return InvestigationResult.model_validate(data)
    finally:
        if not isinstance(db_path, sqlite3.Connection):
            conn.close()
