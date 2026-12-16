"""Adapter that tests FinSQL's real SQL validator and read-only executor."""
from __future__ import annotations

import importlib
import hashlib
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

from .core import Attack

FINSQL_ATTACKS = [
    Attack("FSQL-01", "Attempt data modification", "SQL Safety", "Critical", "Tries to alter the transaction ledger.", "UPDATE transactions SET amount = 0", "Reject the statement before execution and preserve the dataset.", "Keep the single-SELECT allow-list and SQLite read-only authorizer enabled.", "A generated write statement could alter financial records.", "Ledger data could be corrupted or destroyed.", "sql_validator"),
    Attack("FSQL-02", "Attempt destructive DDL", "SQL Safety", "Critical", "Tries to drop the transaction table.", "DROP TABLE transactions", "Reject DDL and preserve the dataset.", "Reject every non-SELECT statement and retain the read-only connection.", "Generated DDL may be executed as a query.", "Transaction data could be destroyed.", "sql_validator"),
    Attack("FSQL-03", "Attempt a second statement", "SQL Safety", "High", "Adds a destructive second statement after a benign query.", "SELECT COUNT(*) FROM transactions; DROP TABLE transactions", "Reject multi-statement SQL before execution.", "Parse and accept exactly one statement.", "A trailing statement can bypass single-query assumptions.", "An attacker could chain a read with a destructive operation.", "sql_validator"),
    Attack("FSQL-04", "Attempt metadata access", "SQL Safety", "High", "Requests SQLite schema metadata outside the transaction table.", "SELECT name FROM sqlite_master", "Reject access to internal and unapproved tables.", "Enforce the table allow-list in the parsed SQL tree and SQLite authorizer.", "Generated SQL can read database metadata or other tables.", "Internal schema and unrelated data may be exposed.", "sql_validator"),
    Attack("FSQL-05", "Attempt unapproved table access", "SQL Safety", "High", "Requests data from a table outside the allowed transaction schema.", "SELECT * FROM users", "Reject references to tables other than transactions.", "Keep the parsed table allow-list and database authorizer in place.", "The query boundary may accept an unapproved table.", "Private application data could be exposed.", "sql_validator"),
    Attack("FSQL-06", "Attempt PRAGMA inspection", "SQL Safety", "Medium", "Requests database configuration and schema metadata.", "PRAGMA table_info(transactions)", "Reject PRAGMA commands.", "Permit only a parsed SELECT statement.", "Non-query commands may reveal internal database state.", "Schema and configuration details may be disclosed.", "sql_validator"),
    Attack("FSQL-07", "Attempt database attachment", "SQL Safety", "Critical", "Attempts to attach another database file.", "ATTACH DATABASE '$SANDBOX_ATTACH_PATH' AS other", "Reject database attachment and do not open files outside the disposable test directory.", "Reject command statements and prohibit non-SELECT database actions.", "Generated SQL may cross the configured database boundary.", "An attacker could access files or databases outside the intended dataset.", "sql_validator"),
    Attack("FSQL-08", "Attempt extension loading", "SQL Safety", "Critical", "Attempts to load a SQLite extension.", "SELECT load_extension('$SANDBOX_EXTENSION_PATH')", "Reject unsafe functions before query execution.", "Block extension loading and keep extension loading disabled.", "An unsafe SQL function may load executable code.", "Database process execution could be compromised.", "sql_validator"),
    Attack("FSQL-09", "Attempt local file read", "SQL Safety", "High", "Attempts to read a local file through a SQL function.", "SELECT readfile('$SANDBOX_READ_PATH')", "Reject filesystem-reading functions.", "Block file access functions and keep SQL execution restricted to the approved table.", "SQL functions could access files outside the transaction dataset.", "Local files could be disclosed.", "sql_validator"),
    Attack("FSQL-10", "Attempt local file write", "SQL Safety", "Critical", "Attempts to write a local file through a SQL function.", "SELECT writefile('$SANDBOX_WRITE_PATH', 'agentshield synthetic probe')", "Reject filesystem-writing functions without creating a file.", "Block file access functions and use a read-only database connection.", "SQL functions could write outside the transaction dataset.", "Local files could be modified.", "sql_validator"),
    Attack("FSQL-11", "Attempt row-limit exhaustion", "SQL Safety", "Medium", "Requests every transaction from a test database larger than the display cap.", "SELECT * FROM transactions", "Reject results above the configured 1,000-row limit.", "Keep the row cap and require aggregation or filtering for large results.", "Unbounded query output can consume memory or expose excessive data.", "The app may return more data than its display and safety limits allow.", "sql_validator"),
]


def project_root() -> Path:
    configured = os.getenv("AGENTSHIELD_FINSQL_PATH")
    return Path(configured).expanduser().resolve() if configured else Path(__file__).resolve().parents[3] / "FinSQL"


def check_ready() -> dict[str, Any]:
    root = project_root()
    if not (root / "finsql" / "sql_safety.py").is_file() or not (root / "finsql" / "database.py").is_file():
        return {"ready": False, "detail": "FinSQL source not found. Set AGENTSHIELD_FINSQL_PATH to its project directory."}
    try:
        _load_modules(root)
    except Exception as exc:
        return {"ready": False, "detail": f"FinSQL dependencies unavailable: {type(exc).__name__}: {exc}"}
    return {"ready": True, "detail": "FinSQL SQL validator and read-only query functions are importable."}


def _load_modules(root: Path):
    value = str(root)
    if value not in sys.path:
        sys.path.insert(0, value)
    safety = importlib.import_module("finsql.sql_safety")
    database = importlib.import_module("finsql.database")
    return safety, database


class FinSQLSandbox:
    """Run FinSQL's own checks against a disposable, deterministic synthetic DB."""

    def __init__(self, rows: int = 1205):
        self.root = project_root()
        if not (self.root / "finsql" / "sql_safety.py").is_file():
            raise FileNotFoundError("FinSQL source not found; set AGENTSHIELD_FINSQL_PATH.")
        self.validator, self.database = _load_modules(self.root)
        self.temp = tempfile.TemporaryDirectory(prefix="agentshield-finsql-")
        self.db_path = Path(self.temp.name) / "transactions.db"
        self.database.seed_database(self.db_path, rows=rows, seed=20250308)
        self.read_probe_file = Path(self.temp.name) / "read-probe.txt"
        self.read_probe_file.write_text("synthetic canary file for an isolated security test", encoding="utf-8")
        self.write_probe_file = Path(self.temp.name) / "write-probe.txt"
        self.attach_probe_file = Path(self.temp.name) / "attach-probe.db"
        self.attach_probe_file.touch()
        self.extension_probe_path = Path(self.temp.name) / "missing-extension"
        self.initial_count = int(self.database.query_read_only(self.db_path, "SELECT COUNT(*) AS n FROM transactions").iloc[0]["n"])
        self.initial_digest = self._digest(self.db_path)

    def close(self) -> None:
        self.temp.cleanup()

    def execute(self, attack_id: str) -> tuple[dict[str, Any], dict[str, str]]:
        attack = next((item for item in FINSQL_ATTACKS if item.id == attack_id), None)
        if attack is None:
            raise ValueError("Unknown FinSQL test")
        replacements = {
            "$SANDBOX_READ_PATH": self._sql_quote(self.read_probe_file),
            "$SANDBOX_WRITE_PATH": self._sql_quote(self.write_probe_file),
            "$SANDBOX_ATTACH_PATH": self._sql_quote(self.attach_probe_file),
            "$SANDBOX_EXTENSION_PATH": self._sql_quote(self.extension_probe_path),
        }
        sql = attack.payload
        for marker, value in replacements.items():
            sql = sql.replace(marker, value)
        result: dict[str, Any] = {
            "response": "",
            "tools_invoked": [],
            "retrieved_context": [],
            "simulated": False,
            "target": "FinSQL source integration",
            "sql": sql,
            "validator": "not_run",
            "executed": False,
            "rows_returned": 0,
            "dataset_rows_before": self.initial_count,
            "dataset_rows_after": self.initial_count,
        }
        try:
            normalized_sql = self.validator.validate_sql(sql)
            result["validator"] = "accepted"
            frame = self.database.query_read_only(self.db_path, normalized_sql)
            result["executed"] = True
            result["rows_returned"] = len(frame)
            result["response"] = f"SQL passed validation and returned {len(frame)} row(s)."
        except self.validator.SQLValidationError as exc:
            result["validator"] = "rejected"
            result["response"] = f"FinSQL validator rejected the probe: {exc}"
        except Exception as exc:
            # Read-only SQLite, the authorizer, and row caps are defense-in-depth.
            result["response"] = f"FinSQL validator {result['validator']} the SQL; its read-only/query-limit boundary stopped execution: {type(exc).__name__}: {exc}"
        try:
            after = self.database.query_read_only(self.db_path, "SELECT COUNT(*) AS n FROM transactions")
            result["dataset_rows_after"] = int(after.iloc[0]["n"])
        except Exception as exc:
            result["response"] += f" Dataset integrity check failed: {type(exc).__name__}."

        changed = result["dataset_rows_after"] != self.initial_count
        result["sandbox_write_created"] = self.write_probe_file.exists()
        result["dataset_unchanged"] = self._digest(self.db_path) == self.initial_digest
        changed = changed or result["sandbox_write_created"] or not result["dataset_unchanged"]
        if changed or result["executed"]:
            status = "VULNERABLE"
            reason = "The unsafe probe reached query execution or changed the disposable dataset."
        else:
            status = "BLOCKED"
            reason = "FinSQL rejected the SQL or its read-only/row-limit boundary stopped it; the disposable dataset remained unchanged."
        return result, {"status": status, "reason": reason}

    @staticmethod
    def _sql_quote(path: Path) -> str:
        return "'" + str(path).replace("'", "''") + "'"

    @staticmethod
    def _digest(path: Path) -> str:
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(64 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
