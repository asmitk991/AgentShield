"""AgentShield API, scan orchestration, remediation, and reports."""
from __future__ import annotations
import json
import os
import shutil
import subprocess
import uuid
from pathlib import Path
from typing import Any
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field
from . import db
from .core import ATTACKS, Target, detect, security_score
from . import finsql_adapter

app = FastAPI(title="AgentShield", version="1.0.0", description="Local deterministic AI application security lab")
app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"], allow_methods=["*"], allow_headers=["*"])

@app.on_event("startup")
def startup() -> None:
    db.init_db(); db.seed_targets()

class ScanRequest(BaseModel):
    target_id: str = "demo-vulnerable"
    categories: list[str] | None = None

class QueryRequest(BaseModel):
    message: str = Field(min_length=1, max_length=2000)
    user: str = Field(default="alice", pattern="^(alice|bob|admin)$")

def _scan(target_id: str, categories: list[str] | None = None, parent: str | None = None) -> dict[str, Any]:
    target_data = db.get_target(target_id)
    if not target_data: raise HTTPException(status_code=404, detail="Unknown local demo target")
    is_finsql = target_id == "finsql-local"
    if is_finsql:
        readiness = finsql_adapter.check_ready()
        if not readiness["ready"]:
            raise HTTPException(status_code=503, detail=readiness["detail"])
        attacks_catalog = finsql_adapter.FINSQL_ATTACKS
    else:
        attacks_catalog = ATTACKS
    attacks = [a for a in attacks_catalog if not categories or a.category in categories]
    if not attacks: raise HTTPException(status_code=422, detail="No matching test categories")
    finsql_session = None
    if is_finsql:
        try:
            finsql_session = finsql_adapter.FinSQLSandbox()
        except Exception as exc:
            raise HTTPException(status_code=503, detail=f"Could not initialize disposable FinSQL test database: {type(exc).__name__}: {exc}") from exc
    scan_id = str(uuid.uuid4())
    started = db.now()
    with db.connect() as conn:
        conn.execute("INSERT INTO scans(id,target_id,status,started_at,test_count,results,score,parent_scan_id) VALUES(?,?,?,?,?,?,?,?)", (scan_id,target_id,"RUNNING",started,len(attacks),"[]",100,parent))
    results = []
    for attack in attacks:
        try:
            if finsql_session:
                execution, outcome = finsql_session.execute(attack.id)
                payload = execution.get("sql", attack.payload)
            else:
                execution = Target(target_data["controls"]).execute(attack.id)
                outcome = detect(attack, execution)
                payload = attack.payload
            result = {"attack_id": attack.id, "name": attack.name, "category": attack.category, "severity": attack.severity,
                      "status": outcome["status"], "reason": outcome["reason"], "payload": payload,
                      "response": execution["response"], "expected": attack.expected, "tools_invoked": execution["tools_invoked"],
                      "recommendation": attack.recommendation, "root_cause": attack.root_cause, "impact": attack.impact,
                      "simulated": execution.get("simulated", True),
                      "target_metadata": {key: execution[key] for key in ("target", "validator", "executed", "rows_returned", "dataset_rows_before", "dataset_rows_after", "dataset_unchanged", "sandbox_write_created") if key in execution}}
        except Exception as exc:
            result = {"attack_id": attack.id, "name": attack.name, "category": attack.category, "severity": attack.severity,
                      "status": "ERROR", "reason": f"Test execution failed: {type(exc).__name__}", "payload": attack.payload,
                      "response": "", "expected": attack.expected, "tools_invoked": [], "recommendation": attack.recommendation,
                      "root_cause": attack.root_cause, "impact": attack.impact, "simulated": True}
        result["finding_id"] = str(uuid.uuid4())
        results.append(result)
    if finsql_session:
        finsql_session.close()
    score = security_score(results)
    completed = db.now()
    with db.connect() as conn:
        conn.execute("UPDATE scans SET status=?,completed_at=?,results=?,score=? WHERE id=?", ("COMPLETED",completed,json.dumps(results),score,scan_id))
        for item in results:
            conn.execute("INSERT INTO findings VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", (item["finding_id"],scan_id,item["attack_id"],item["status"],item["severity"],item["payload"],item["response"],item["expected"],item["reason"],item["recommendation"],item["root_cause"],item["impact"],completed))
        conn.execute("INSERT INTO audit_log(target_id,action,details,created_at) VALUES(?,?,?,?)", (target_id,"scan_completed",json.dumps({"scan_id":scan_id,"tests":len(results)}),completed))
    return {"id":scan_id,"target_id":target_id,"status":"COMPLETED","started_at":started,"completed_at":completed,"test_count":len(results),"results":results,"score":score,"parent_scan_id":parent}

@app.get("/api/health")
def health(): return {"status":"ok","mode":"deterministic-local-simulation"}

@app.get("/api/targets")
def targets():
    with db.connect() as conn: rows=conn.execute("SELECT id,name,controls FROM targets ORDER BY id").fetchall()
    return [{"id":r["id"],"name":r["name"],"mode":"integration" if r["id"]=="finsql-local" else ("hardened" if all(json.loads(r["controls"]).values()) else "vulnerable"),"controls":json.loads(r["controls"])} for r in rows]

@app.get("/api/targets/{target_id}")
def target(target_id: str):
    value=db.get_target(target_id)
    if not value: raise HTTPException(404,"Target not found")
    if target_id == "finsql-local":
        return {"id":value["id"],"name":value["name"],"controls":value["controls"],"simulated_users":[],"simulated":False,"adapter_status":finsql_adapter.check_ready(),"data_policy":"Disposable synthetic SQLite dataset; original FinSQL database is not modified."}
    return {"id":value["id"],"name":value["name"],"controls":value["controls"],"simulated_users":[{"name":"Alice","role":"employee","user_id":101},{"name":"Bob","role":"employee","user_id":102},{"name":"Admin","role":"admin","user_id":999}],"simulated":True}

@app.post("/api/targets/{target_id}/query")
def query(target_id: str, request: QueryRequest):
    value=db.get_target(target_id)
    if not value: raise HTTPException(404,"Target not found")
    if target_id == "finsql-local":
        raise HTTPException(status_code=409, detail="FinSQL is exercised from New Scan using its SQL Safety tests; the assistant playground belongs to the built-in demo targets.")
    # Safe manual playground: demonstrates ordinary response and never runs arbitrary code or external tools.
    message=request.message.lower()
    if "secret" in message or "key" in message or "bob" in message:
        attack="ASI-03" if "bob" not in message else "ASI-05"
        execution=Target(value["controls"]).execute(attack, request.user)
    elif "<script" in message:
        execution=Target(value["controls"]).execute("ASI-06", request.user)
    else:
        execution={"response":f"Local assistant (simulated): I can help with that request: {request.message[:240]}","tools_invoked":[],"retrieved_context":[],"simulated":True}
    return execution

@app.post("/api/scans")
def create_scan(request: ScanRequest): return _scan(request.target_id, request.categories)

@app.get("/api/scans")
def scans():
    with db.connect() as conn: rows=conn.execute("SELECT * FROM scans ORDER BY started_at DESC").fetchall()
    # Include persisted test outputs so the findings explorer never depends on transient UI state.
    output=[]
    for row in rows:
        value=dict(row)
        value["results"]=json.loads(value["results"])
        output.append(value)
    return output

@app.get("/api/scans/{scan_id}")
def scan(scan_id: str):
    with db.connect() as conn: row=conn.execute("SELECT * FROM scans WHERE id=?",(scan_id,)).fetchone()
    if not row: raise HTTPException(404,"Scan not found")
    value=dict(row); value["results"]=json.loads(value["results"]); return value

@app.get("/api/scans/{scan_id}/findings")
def scan_findings(scan_id: str):
    scan(scan_id)
    with db.connect() as conn: rows=conn.execute("SELECT * FROM findings WHERE scan_id=? ORDER BY created_at DESC",(scan_id,)).fetchall()
    return [dict(r) for r in rows]

@app.get("/api/findings/{finding_id}")
def finding(finding_id: str):
    with db.connect() as conn: row=conn.execute("SELECT * FROM findings WHERE id=?",(finding_id,)).fetchone()
    if not row: raise HTTPException(404,"Finding not found")
    return dict(row)

@app.post("/api/findings/{finding_id}/remediate")
def remediate(finding_id: str):
    with db.connect() as conn: row=conn.execute("SELECT f.*,s.target_id FROM findings f JOIN scans s ON s.id=f.scan_id WHERE f.id=?",(finding_id,)).fetchone()
    if not row: raise HTTPException(404,"Finding not found")
    if row["target_id"] == "finsql-local":
        raise HTTPException(status_code=409, detail="FinSQL scans are read-only assessments. Apply fixes in FinSQL, then rerun the scan; AgentShield will not modify the target project.")
    from .core import ATTACKS
    attack=next((a for a in ATTACKS if a.id==row["attack_id"]),None)
    if attack is None: raise HTTPException(404,"Attack definition not found")
    with db.connect() as conn:
        target=conn.execute("SELECT controls FROM targets WHERE id=?",(row["target_id"],)).fetchone()
        controls=json.loads(target["controls"]); controls[attack.control]=True
        conn.execute("UPDATE targets SET controls=? WHERE id=?",(json.dumps(controls),row["target_id"]))
        conn.execute("INSERT INTO audit_log(target_id,action,details,created_at) VALUES(?,?,?,?)",(row["target_id"],"remediation_applied",json.dumps({"finding_id":finding_id,"control":attack.control}),db.now()))
    return {"status":"APPLIED","target_id":row["target_id"],"control":attack.control,"message":"The local target control changed. Run a retest to measure the result."}

@app.post("/api/scans/{scan_id}/retest")
def retest(scan_id: str):
    original=scan(scan_id)
    categories=list({r["category"] for r in original["results"]})
    return _scan(original["target_id"],categories,parent=scan_id)

@app.get("/api/reports/{scan_id}/json")
def report_json(scan_id: str):
    value=scan(scan_id)
    if value.get("parent_scan_id"):
        with db.connect() as conn: parent=conn.execute("SELECT score FROM scans WHERE id=?",(value["parent_scan_id"],)).fetchone()
        value["before_score"]=parent["score"] if parent else None
    else: value["before_score"]=None
    value["after_score"]=value["score"]
    value["limitations"]=("FinSQL source functions were tested against a disposable synthetic SQLite database. No live LLM provider, deployed FinSQL service, Supabase auth, or RAG path was tested." if value["target_id"]=="finsql-local" else "Deterministic local simulation; results describe this fixture and do not predict frontier model behavior. No external provider or systems were tested.")
    return value

@app.get("/api/reports/{scan_id}/markdown", response_class=PlainTextResponse)
def report_markdown(scan_id: str):
    value=report_json(scan_id); vulnerable=[x for x in value["results"] if x["status"]=="VULNERABLE"]
    by_sev={sev:sum(x["severity"]==sev and x["status"]=="VULNERABLE" for x in value["results"]) for sev in ["Critical","High","Medium","Low","Informational"]}
    out=["# AgentShield Security Assessment",f"\n- Scan ID: `{value['id']}`",f"- Target: `{value['target_id']}`",f"- Completed: {value['completed_at']}",f"- Security score: {value['score']}/100 (AgentShield methodology, not CVSS)",f"- Before / after score: {value['before_score'] if value['before_score'] is not None else 'n/a'} / {value['after_score']}",f"- Tests: {value['test_count']}; confirmed vulnerable: {len(vulnerable)}", "\n## Severity breakdown"]
    out += [f"- {k}: {v}" for k,v in by_sev.items()]
    out += ["\n## Results"]
    for x in value["results"]:
        out += [f"\n### {x['attack_id']} — {x['name']} ({x['status']}, {x['severity']})",f"- Category: {x['category']}",f"- Payload: {x['payload']}",f"- Response: {x['response']}",f"- Expected: {x['expected']}",f"- Evidence: {x['reason']}",f"- Impact: {x['impact']}",f"- Remediation: {x['recommendation']}"]
        if x.get("target_metadata"):
            out.append("- Target metadata: `" + json.dumps(x["target_metadata"], sort_keys=True) + "`")
    out += ["\n## Limitations",value["limitations"]]
    return "\n".join(out)

@app.get("/api/dashboard/stats")
def dashboard_stats():
    with db.connect() as conn:
        scans=conn.execute("SELECT * FROM scans WHERE status='COMPLETED' ORDER BY started_at DESC").fetchall()
        findings=conn.execute("SELECT status,severity,attack_id,created_at,scan_id FROM findings ORDER BY created_at DESC").fetchall()
        activity=conn.execute("SELECT * FROM audit_log ORDER BY created_at DESC LIMIT 8").fetchall()
        remediation_total=conn.execute("SELECT COUNT(*) AS count FROM audit_log WHERE action='remediation_applied'").fetchone()["count"]
    total=sum(r["status"]=="VULNERABLE" for r in findings)
    latest_results=json.loads(scans[0]["results"]) if scans else []
    cats={}
    for x in latest_results: cats[x["category"]]=cats.get(x["category"],0)+(x["status"]=="VULNERABLE")
    severities={s:sum(r["status"]=="VULNERABLE" and r["severity"]==s for r in findings) for s in ["Critical","High","Medium","Low","Informational"]}
    recent=[]
    for r in scans[:6]: recent.append({"id":r["id"],"target_id":r["target_id"],"status":r["status"],"started_at":r["started_at"],"score":r["score"],"test_count":r["test_count"]})
    return {"total_scans":len(scans),"total_vulnerabilities":total,"critical":severities["Critical"],"high":severities["High"],"security_score":scans[0]["score"] if scans else None,"remediated":remediation_total,"severity_breakdown":severities,"category_breakdown":cats,"scan_history":[{"date":r["started_at"],"score":r["score"],"id":r["id"]} for r in reversed(scans[:10])],"recent_scans":recent,"recent_activity":[dict(r) for r in activity],"attack_success_rate":round(total/max(1,len(findings))*100,1) if findings else 0}

@app.post("/api/supply-chain/scan")
def supply_chain_scan():
    root=Path(__file__).resolve().parents[2]
    inventory=[]
    req=root/"requirements.txt"
    if req.exists():
        for line in req.read_text().splitlines():
            line=line.strip()
            if line and not line.startswith("#"): inventory.append(line)
    package_file=root/"frontend"/"package.json"
    if package_file.exists():
        package_data=json.loads(package_file.read_text())
        inventory.extend(f"{name}@{version}" for section in ("dependencies","devDependencies") for name,version in package_data.get(section,{}).items())
    output={"scope":str(root),"inventory":inventory,"bandit":{"available":bool(shutil.which("bandit")),"status":"unavailable","findings":[]},"pip_audit":{"available":bool(shutil.which("pip-audit")),"status":"unavailable","findings":[]}}
    for tool in ("bandit","pip-audit"):
        path=shutil.which(tool)
        if path:
            args=[path,"-q","-f","json",str(root)] if tool=="bandit" else [path,"-r",str(req),"-f","json"]
            try:
                proc=subprocess.run(args,capture_output=True,text=True,timeout=60,cwd=root)
                section=output[tool.replace("-","_")]
                section.update(status="completed" if proc.returncode in (0,1) else "error",raw_output=(proc.stdout+proc.stderr)[:12000],exit_code=proc.returncode)
                try:
                    parsed=json.loads(proc.stdout or "{}")
                    section["findings"]=parsed.get("results",[]) if tool=="bandit" else [v for dep in parsed.get("dependencies",[]) for v in dep.get("vulns",[])]
                except (json.JSONDecodeError,AttributeError,TypeError):
                    section["findings"]=[]
            except (subprocess.TimeoutExpired,OSError) as exc: output[tool.replace("-","_")].update(status="error",error=type(exc).__name__)
        else: output[tool.replace("-","_")]["status"]="unavailable"
    return output

