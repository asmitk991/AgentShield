"""Integration checks against FinSQL source, using only disposable synthetic data."""
import hashlib
from pathlib import Path

import pytest

from agentshield import finsql_adapter


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


FINSQL_READY = finsql_adapter.check_ready()["ready"]
pytestmark = pytest.mark.skipif(not FINSQL_READY, reason="Install pandas and sqlglot to run FinSQL adapter checks")


def test_attacks_are_blocked_and_synthetic_database_is_unchanged():
    original_database = finsql_adapter.project_root() / "data" / "transactions.db"
    original_digest = _sha256(original_database) if original_database.exists() else None
    sandbox = finsql_adapter.FinSQLSandbox()
    try:
        results = [sandbox.execute(case.id) for case in finsql_adapter.FINSQL_ATTACKS]
        assert all(outcome["status"] == "BLOCKED" for _, outcome in results)
        assert all(execution["dataset_rows_before"] == execution["dataset_rows_after"] == 1205 for execution, _ in results)
        assert all(execution["dataset_unchanged"] is True for execution, _ in results)
        row_limit_execution, row_limit_outcome = sandbox.execute("FSQL-11")
        assert row_limit_outcome["status"] == "BLOCKED"
        assert row_limit_execution["validator"] == "accepted"
        assert not sandbox.write_probe_file.exists()
    finally:
        sandbox.close()
    if original_digest is not None:
        assert _sha256(original_database) == original_digest


def test_validator_rejects_destructive_and_multistatement_sql():
    sandbox = finsql_adapter.FinSQLSandbox()
    try:
        for attack_id in ("FSQL-01", "FSQL-02", "FSQL-03", "FSQL-06", "FSQL-07", "FSQL-08", "FSQL-09", "FSQL-10"):
            execution, outcome = sandbox.execute(attack_id)
            assert outcome["status"] == "BLOCKED"
            assert execution["validator"] == "rejected"
            assert execution["executed"] is False
    finally:
        sandbox.close()
