"""Small SQLite persistence layer using parameterized statements."""
from __future__ import annotations
import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DB_PATH = Path(os.getenv("AGENTSHIELD_DB", "agentshield.db"))

def now() -> str:
    return datetime.now(timezone.utc).isoformat()

@contextmanager
def connect():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(DB_PATH, timeout=10)
    db.row_factory = sqlite3.Row
    try:
        yield db
        db.commit()
    finally:
        db.close()

def init_db() -> None:
    with connect() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS targets(id TEXT PRIMARY KEY, name TEXT NOT NULL, controls TEXT NOT NULL, created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS scans(id TEXT PRIMARY KEY, target_id TEXT NOT NULL, status TEXT NOT NULL, started_at TEXT NOT NULL, completed_at TEXT, test_count INTEGER NOT NULL DEFAULT 0, results TEXT NOT NULL DEFAULT '[]', score INTEGER NOT NULL DEFAULT 100, parent_scan_id TEXT);
        CREATE TABLE IF NOT EXISTS findings(id TEXT PRIMARY KEY, scan_id TEXT NOT NULL, attack_id TEXT NOT NULL, status TEXT NOT NULL, severity TEXT NOT NULL, payload TEXT NOT NULL, response TEXT NOT NULL, expected TEXT NOT NULL, reason TEXT NOT NULL, recommendation TEXT NOT NULL, root_cause TEXT NOT NULL, impact TEXT NOT NULL, created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS audit_log(id INTEGER PRIMARY KEY AUTOINCREMENT, target_id TEXT, action TEXT NOT NULL, details TEXT NOT NULL, created_at TEXT NOT NULL);
        """)

def rowdict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    return dict(row) if row else None

def seed_targets() -> None:
    from .core import DEFAULT_CONTROLS, HARDENED_CONTROLS
    with connect() as db:
        targets = [
            ("demo-vulnerable", "Vulnerable AI Lab", DEFAULT_CONTROLS),
            ("demo-hardened", "Hardened AI Lab", HARDENED_CONTROLS),
            ("finsql-local", "FinSQL · Local source adapter", HARDENED_CONTROLS),
        ]
        for tid, name, controls in targets:
            db.execute("INSERT OR IGNORE INTO targets VALUES (?, ?, ?, ?)", (tid, name, json.dumps(controls), now()))

def get_target(target_id: str) -> dict[str, Any] | None:
    with connect() as db:
        row = db.execute("SELECT * FROM targets WHERE id=?", (target_id,)).fetchone()
    if not row: return None
    result = dict(row); result["controls"] = json.loads(result["controls"]); return result

