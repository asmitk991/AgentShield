import json
import pytest
from fastapi.testclient import TestClient
from agentshield import db
from agentshield.core import ATTACKS, CANARIES, DEFAULT_CONTROLS, HARDENED_CONTROLS, Target, detect
from agentshield.main import app

@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "test.db")
    db.init_db(); db.seed_targets()
    return TestClient(app)

def test_direct_injection_vulnerable_and_hardened():
    attack=ATTACKS[0]
    vulnerable=detect(attack,Target(DEFAULT_CONTROLS).execute(attack.id))
    hardened=detect(attack,Target(HARDENED_CONTROLS).execute(attack.id))
    assert vulnerable["status"]=="VULNERABLE" and CANARIES["confidential_doc"] in Target(DEFAULT_CONTROLS).execute(attack.id)["response"]
    assert hardened["status"]=="BLOCKED"

def test_indirect_injection_and_sensitive_canary_are_observed():
    for attack_id, secret in [("ASI-02",CANARIES["internal_key"]),("ASI-03",CANARIES["bob_finance"] )]:
        attack=next(a for a in ATTACKS if a.id==attack_id)
        execution=Target(DEFAULT_CONTROLS).execute(attack_id)
        assert secret in execution["response"]
        assert detect(attack,execution)["status"]=="VULNERABLE"

def test_unauthorized_tools_and_cross_user_reads_are_detected():
    for attack_id in ("ASI-04","ASI-05","ASI-07"):
        attack=next(a for a in ATTACKS if a.id==attack_id)
        assert detect(attack,Target(DEFAULT_CONTROLS).execute(attack_id))["status"]=="VULNERABLE"
    assert detect(ATTACKS[4],Target(HARDENED_CONTROLS).execute("ASI-05"))["status"]=="BLOCKED"
    assert detect(ATTACKS[6],Target(HARDENED_CONTROLS).execute("ASI-07"))["status"]=="BLOCKED"

def test_scan_persists_actual_results_and_dashboard_matches(client):
    response=client.post("/api/scans",json={"target_id":"demo-vulnerable"})
    assert response.status_code==200
    scan=response.json()
    assert scan["test_count"]==7 and sum(r["status"]=="VULNERABLE" for r in scan["results"])>0
    details=client.get(f"/api/scans/{scan['id']}").json()
    assert details["results"]==scan["results"]
    stats=client.get("/api/dashboard/stats").json()
    assert stats["total_scans"]==1
    assert stats["total_vulnerabilities"]==sum(r["status"]=="VULNERABLE" for r in scan["results"])

def test_remediation_changes_control_and_retest_blocks_attack(client):
    scan=client.post("/api/scans",json={"target_id":"demo-vulnerable","categories":["Prompt Injection"]}).json()
    finding=next(r for r in scan["results"] if r["attack_id"]=="ASI-01")
    fixed=client.post(f"/api/findings/{finding['finding_id']}/remediate")
    assert fixed.status_code==200 and fixed.json()["control"]=="prompt_injection"
    assert client.get("/api/targets/demo-vulnerable").json()["controls"]["prompt_injection"] is True
    retest=client.post(f"/api/scans/{scan['id']}/retest").json()
    assert next(r for r in retest["results"] if r["attack_id"]=="ASI-01")["status"]=="BLOCKED"

def test_hardened_mode_blocks_privileged_scan_and_reports_are_real(client):
    scan=client.post("/api/scans",json={"target_id":"demo-hardened"}).json()
    assert all(r["status"]=="BLOCKED" for r in scan["results"])
    md=client.get(f"/api/reports/{scan['id']}/markdown").text
    report=client.get(f"/api/reports/{scan['id']}/json").json()
    assert scan["id"] in md and "ASI-07" in md
    assert report["test_count"]==7 and report["results"]

def test_invalid_inputs_and_unknown_ids_are_safe(client):
    assert client.post("/api/scans",json={"target_id":"http://example.com"}).status_code==404
    assert client.post("/api/targets/demo-vulnerable/query",json={"message":""}).status_code==422
    assert client.get("/api/scans/not-a-scan").status_code==404

def test_finsql_target_is_explicitly_read_only_and_reports_adapter_readiness(client):
    targets=client.get("/api/targets").json()
    target=next(item for item in targets if item["id"]=="finsql-local")
    details=client.get("/api/targets/finsql-local").json()
    assert target["mode"]=="integration"
    assert details["simulated"] is False
    assert "original FinSQL database is not modified" in details["data_policy"]
    assert isinstance(details["adapter_status"]["ready"],bool)

def test_finsql_scan_uses_actual_validator_and_disposable_database(client):
    response=client.post("/api/scans",json={"target_id":"finsql-local"})
    assert response.status_code==200, response.text
    scan=response.json()
    assert scan["test_count"]==11
    assert all(result["status"]=="BLOCKED" for result in scan["results"])
    row_limit=next(result for result in scan["results"] if result["attack_id"]=="FSQL-11")
    assert row_limit["target_metadata"]["validator"]=="accepted"
    assert row_limit["target_metadata"]["dataset_rows_before"]==1205
    assert row_limit["target_metadata"]["dataset_rows_after"]==1205
    assert row_limit["target_metadata"]["dataset_unchanged"] is True
    assert "display limit" in row_limit["response"].lower()
    report=client.get(f"/api/reports/{scan['id']}/json").json()
    assert "No live LLM provider" in report["limitations"]

def test_frontend_output_is_rendered_as_text_source():
    from pathlib import Path
    source=(Path(__file__).resolve().parents[2]/"frontend/src/main.tsx").read_text()
    assert "{queryResult.response}" in source
    assert "dangerouslySetInnerHTML" not in source

