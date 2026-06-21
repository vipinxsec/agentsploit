"""SQLite state database for scan persistence and cross-run intelligence."""

from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from agentsploit.engine.result import Finding

DEFAULT_DB_PATH = Path.home() / ".agentsploit" / "state.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS targets (
    id TEXT PRIMARY KEY,
    type TEXT NOT NULL,
    url TEXT NOT NULL,
    first_scanned TEXT NOT NULL,
    last_scanned TEXT NOT NULL,
    metadata TEXT DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL REFERENCES targets(id),
    started_at TEXT NOT NULL,
    finished_at TEXT,
    status TEXT NOT NULL DEFAULT 'running',
    config TEXT DEFAULT '{}',
    summary TEXT DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL REFERENCES scans(id),
    target_id TEXT NOT NULL REFERENCES targets(id),
    module TEXT NOT NULL,
    payload_id TEXT NOT NULL,
    owasp_id TEXT,
    severity TEXT NOT NULL,
    confidence TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT,
    evidence TEXT DEFAULT '{}',
    cvss_score REAL,
    cvss_vector TEXT,
    evaluation_method TEXT,
    judge_reasoning TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS patterns (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_type TEXT NOT NULL,
    module TEXT NOT NULL,
    payload_id TEXT NOT NULL,
    technique TEXT,
    target_metadata TEXT DEFAULT '{}',
    success_count INTEGER DEFAULT 1,
    last_seen TEXT NOT NULL,
    UNIQUE(target_type, module, payload_id)
);
"""


class StateDB:
    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = db_path or DEFAULT_DB_PATH
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn: sqlite3.Connection | None = None

    def connect(self) -> None:
        self._conn = sqlite3.connect(str(self.db_path))
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(SCHEMA)

    def close(self) -> None:
        if self._conn:
            self._conn.close()

    @property
    def conn(self) -> sqlite3.Connection:
        if not self._conn:
            self.connect()
        assert self._conn is not None
        return self._conn

    def create_target(self, target_type: str, url: str, metadata: dict[str, Any] | None = None) -> str:
        now = datetime.now(timezone.utc).isoformat()
        existing = self.conn.execute(
            "SELECT id FROM targets WHERE url = ?", (url,)
        ).fetchone()
        if existing:
            self.conn.execute(
                "UPDATE targets SET last_scanned = ? WHERE id = ?",
                (now, existing["id"]),
            )
            self.conn.commit()
            return existing["id"]

        target_id = uuid.uuid4().hex[:12]
        self.conn.execute(
            "INSERT INTO targets (id, type, url, first_scanned, last_scanned, metadata) VALUES (?, ?, ?, ?, ?, ?)",
            (target_id, target_type, url, now, now, json.dumps(metadata or {})),
        )
        self.conn.commit()
        return target_id

    def create_scan(self, target_id: str, config: dict[str, Any] | None = None) -> str:
        scan_id = uuid.uuid4().hex[:8]
        now = datetime.now(timezone.utc).isoformat()
        self.conn.execute(
            "INSERT INTO scans (id, target_id, started_at, config) VALUES (?, ?, ?, ?)",
            (scan_id, target_id, now, json.dumps(config or {})),
        )
        self.conn.commit()
        return scan_id

    def finish_scan(self, scan_id: str, summary: dict[str, Any]) -> None:
        now = datetime.now(timezone.utc).isoformat()
        self.conn.execute(
            "UPDATE scans SET finished_at = ?, status = 'completed', summary = ? WHERE id = ?",
            (now, json.dumps(summary), scan_id),
        )
        self.conn.commit()

    def save_finding(self, scan_id: str, target_id: str, finding: Finding) -> None:
        self.conn.execute(
            """INSERT INTO findings
            (id, scan_id, target_id, module, payload_id, owasp_id, severity, confidence,
             title, description, evidence, cvss_score, cvss_vector, evaluation_method,
             judge_reasoning, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                finding.id,
                scan_id,
                target_id,
                finding.module,
                finding.payload_id,
                finding.owasp_id,
                finding.severity.value,
                finding.confidence.value,
                finding.title,
                finding.description,
                json.dumps(finding.evidence.request + "|||" + finding.evidence.response),
                finding.cvss_score,
                finding.cvss_vector,
                finding.evaluation_method,
                finding.judge_reasoning,
                finding.timestamp.isoformat(),
            ),
        )
        self.conn.commit()

    def record_pattern(self, target_type: str, module: str, payload_id: str, technique: str = "") -> None:
        now = datetime.now(timezone.utc).isoformat()
        self.conn.execute(
            """INSERT INTO patterns (target_type, module, payload_id, technique, last_seen)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(target_type, module, payload_id)
            DO UPDATE SET success_count = success_count + 1, last_seen = ?""",
            (target_type, module, payload_id, technique, now, now),
        )
        self.conn.commit()

    def get_scan_findings(self, scan_id: str) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT * FROM findings WHERE scan_id = ? ORDER BY severity", (scan_id,)
        ).fetchall()
        return [dict(r) for r in rows]

    def get_completed_payloads(self, scan_id: str) -> set[str]:
        rows = self.conn.execute(
            "SELECT payload_id FROM findings WHERE scan_id = ?", (scan_id,)
        ).fetchall()
        return {r["payload_id"] for r in rows}

    def get_effective_patterns(self, target_type: str, module: str) -> list[str]:
        rows = self.conn.execute(
            """SELECT payload_id FROM patterns
            WHERE target_type = ? AND module = ?
            ORDER BY success_count DESC LIMIT 20""",
            (target_type, module),
        ).fetchall()
        return [r["payload_id"] for r in rows]

    def __enter__(self) -> StateDB:
        self.connect()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()
