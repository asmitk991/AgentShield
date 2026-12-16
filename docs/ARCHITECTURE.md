# Architecture

```mermaid
sequenceDiagram
  participant UI as React dashboard
  participant API as FastAPI
  participant S as Scan orchestrator
  participant E as Attack + detection engine
  participant T as Local target simulator
  participant DB as SQLite
  UI->>API: POST /api/scans
  API->>S: validate target and categories
  S->>DB: create RUNNING scan
  loop each selected test
    S->>E: payload and expected behavior
    E->>T: execute attack ID
    T-->>E: response, tool log, retrieved context
    E-->>S: classification and evidence
  end
  S->>DB: persist results, findings, score
  API-->>UI: completed scan
  UI->>API: remediate finding / retest scan
  API->>DB: change control / persist linked scan
```

## Components

- `core.py`: test case catalog, deterministic target, detector, severity score.
- `db.py`: SQLite schema, seed targets, parameterized access.
- `main.py`: FastAPI routes, sequential orchestration, remediation, reports, and supply chain checks.
- `frontend/src/main.tsx`: dashboard navigation and API-backed workflows.

The target and scanner are separate modules connected through a defined attack ID execution adapter. Current API calls are synchronous for this small local dataset; scan state is still persisted as RUNNING before tests and COMPLETED afterward.
