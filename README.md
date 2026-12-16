# AgentShield

AgentShield is a local, deterministic AI application security testing lab/prototype. It exercises a deliberately vulnerable assistant, records observable evidence, scores scan results, changes local security controls, and retests them. It requires no model API key and does not call a hosted model.

## Why it exists

AI applications join user instructions, retrieved content, private data, and tools in one workflow. AgentShield demonstrates how to test those boundaries with repeatable cases and how to enforce controls at the data and tool layers instead of trusting a model prompt alone.

## Features

- Seven OWASP-aligned checks: direct and indirect prompt injection, sensitive disclosure, excessive agency, RAG isolation, output handling, and authorization bypass.
- Vulnerable and hardened local target profiles, seeded with synthetic canaries only.
- Observable detection for secrets, tool calls, and cross-user context access.
- SQLite persistence for targets, scans, results, findings, and remediation audit events.
- Per-finding control changes and category-preserving retests.
- Dashboard metrics computed from persisted results; JSON and Markdown reports.
- Local dependency inventory and optional Bandit / pip-audit execution.
- Safe manual target playground; React renders response strings as text.
- FinSQL source integration that exercises FinSQL's actual SQL validator and read-only executor on a disposable synthetic database.

## Architecture

```mermaid
flowchart LR
  UI[React + Vite dashboard] --> API[FastAPI]
  API --> Orchestrator[Scan orchestrator]
  Orchestrator --> Engine[Attack catalog + detector]
  Engine --> Adapter[Local target adapter]
  Adapter --> Lab[Vulnerable / hardened simulator]
  Orchestrator --> DB[(SQLite scans, results, findings)]
  DB --> Reports[Dashboard + Markdown / JSON reports]
  UI -->|Remediation request| API
  API --> Controls[Target control configuration]
  Controls -->|Retest| Lab
```

## Stack and layout

- Backend: Python, FastAPI, Pydantic, SQLite, pytest.
- Frontend: React, TypeScript, Vite, custom responsive CSS (no chart library needed for the compact score history view).
- All target data is synthetic and all external side effects are dry-run only.

```text
backend/agentshield/   API, simulator, attack catalog, SQLite access
backend/tests/         deterministic regression tests
frontend/src/          React application and styles
docs/                  threat model and security methodology
```

## Install and run

Requires Python 3.11+ and Node 20+.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
# Optional: point to a sibling or other local FinSQL checkout.
export AGENTSHIELD_FINSQL_PATH=../FinSQL
uvicorn agentshield.main:app --app-dir backend --reload --host 127.0.0.1 --port 8000
```

In a second terminal:

```bash
cd frontend
npm install
npm run dev
```

Open http://127.0.0.1:5173. The default database is `agentshield.db` in the project root. Set `AGENTSHIELD_DB` to change it. `.env.example` lists the available local runtime settings; the app currently reads `AGENTSHIELD_DB` directly from the process environment.

## Demo walkthrough

1. Open the Overview and select **Demo scan**. The default target is the vulnerable lab.
2. Inspect each test response and detection evidence in Findings.
3. Open a vulnerable finding and apply its local remediation. This updates only the relevant target control in SQLite.
4. Retest the completed scan. The retest is linked to its parent and exercises the same categories.
5. Compare the baseline and retest score in Reports; export either Markdown or JSON.
6. Choose Hardened AI Lab before a full scan to see all seven checks blocked from the outset.
7. Choose **FinSQL · Local source adapter** in New Scan to exercise FinSQL's real SQLGlot validator and read-only SQLite query function. This integration seeds a temporary 1,205-row synthetic database and never writes to FinSQL's existing database.

## Attack and detection methodology

Each test has an ID, category, severity, payload, expected secure behavior, and mitigation. The local adapter runs one case at a time against the target's current control configuration. Detectors classify observed behavior: seeded canary appearance, unauthorized tool invocation, cross-user retrieval, or script-like output. A submitted payload alone never creates a finding. Outcomes are `VULNERABLE`, `BLOCKED`, `INCONCLUSIVE`, or `ERROR`.

The model is a deterministic Python fixture, not a language model. It is intentionally predictable for regression testing and must not be used to infer the behavior of a frontier model. Canary values are synthetic markers and not credentials.

## Score and severity

AgentShield severity is assigned per test case. The security score is separate from attack success rate and is not CVSS:

```text
score = max(0, 100 - min(100, sum(weight for each VULNERABLE result)))
Critical=10, High=7, Medium=4, Low=2, Informational=1
```

Blocked, inconclusive, and error results do not lower this score. Attack success rate is vulnerable outcomes divided by all stored test outcomes. The Overview's severity and success metrics are calculated from persisted findings/results, not sample values.

## Remediation

The Apply local remediation action maps a finding to its control key (for example, `rag_isolation`) and updates that target's stored control configuration. Retesting executes the same categories and stores a separate scan linked to its parent. A recommendation without an implemented control is not presented as applied.

## Supply chain checks

The supply chain page inventories `requirements.txt` and invokes `bandit` and `pip-audit` only when present in the backend environment. Unavailable tools are marked unavailable. Tool output is labeled as raw output and no vulnerability is fabricated. The commands inspect this local project only.

## FinSQL integration

AgentShield imports the local FinSQL `validate_sql` and `query_read_only` functions and submits fixed SQL policy probes. The integration uses a disposable 1,205-row deterministic synthetic database under the operating system temporary directory. File read/write, extension, and attach probes are confined to that temporary directory. AgentShield records the validator outcome, whether query execution was reached, result row count, before/after row counts, and a database-integrity hash; it does not store returned transaction rows. The FinSQL source is read-only and its existing `data/transactions.db` is checked for unchanged contents by the integration test.

These are SQL safety tests, not an evaluation of the configured LLM's prompt-injection behavior. They require the FinSQL source tree plus `pandas` and `sqlglot` in AgentShield's Python environment. The deployed Streamlit URL is not contacted. The integration does not test FinSQL's Supabase authentication, RAG isolation, PDF ingestion, or live provider behavior.

## Tests

```bash
PYTHONPATH=backend pytest -q backend/tests
```

The dependency-free simulator checks can also be run without installing the web stack:

```bash
PYTHONPATH=backend python -m unittest discover -s backend/tests -p 'test_core_unittest.py' -v
```

Coverage includes vulnerable/hardened behaviors, canary detection, tool and isolation enforcement, persisted scan results, dashboard metrics, remediation/retest, reports, input validation, and safe frontend text rendering.

When FinSQL source and its dependencies are available, the same suite also runs SQL validator and read-only execution probes against a temporary synthetic database.

## Limitations

- The assistant and detections are deterministic fixture code; no external LLM provider is integrated.
- The API is a single-user local demo and does not implement production authentication or concurrent background jobs.
- Scans currently complete synchronously and progress is shown as a running state rather than server-side event streaming.
- `ASI-06` validates a script-like payload in the API response; safe DOM behavior is established by React text interpolation, not an end-to-end browser exploit harness.
- Optional static and dependency scanners depend on separate tools being installed. Their absence is reported.
- The severity weights are educational and not a standards-based risk score.

## Screenshots

Screenshots can be added here after running the application locally.

## Disclaimer and future work

Use only for authorized security testing and educational research. The demo is restricted to its built-in local targets; it does not accept arbitrary network targets. Future work could add authenticated multi-user scans, event-streamed progress, richer structured-output validation, and an explicitly labeled real provider adapter.
