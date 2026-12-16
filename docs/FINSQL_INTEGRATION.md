# FinSQL integration

## Scope

This adapter exercises the local FinSQL source code without editing that project or contacting its deployed Streamlit application. It calls the actual `finsql.sql_safety.validate_sql` and `finsql.database.query_read_only` functions.

## Test data and containment

Each scan creates a disposable database under the system temporary directory using FinSQL's deterministic data seeder with 1,205 synthetic transaction rows. This allows the existing 1,000-row display cap to be tested. The existing FinSQL database is never opened for writes. File read, file write, extension-load, and database-attach probes use paths inside the disposable test directory; the directory is removed after the scan.

The adapter stores SQL text, validator outcome, whether execution was reached, row counts, a SHA-256 integrity comparison, detector reason, and the expected behavior. It does not store returned transaction rows. A probe is `VULNERABLE` only if unsafe SQL reaches execution or the disposable dataset changes. Rejected SQL or execution stopped by the read-only/query limit is `BLOCKED`.

## Cases

- UPDATE and DROP statements.
- Multiple statements in one payload.
- SQLite metadata and unapproved table access.
- PRAGMA and ATTACH.
- Extension loading and file read/write SQL functions.
- A query that exceeds the configured 1,000-row result cap.

All checks are expected to be blocked by FinSQL's current protections. If the integration reports only blocked results, that demonstrates verified defensive behavior; it does not constitute a discovered vulnerability. Do not weaken the real FinSQL application to manufacture a finding.

## Not covered

This adapter does not call the configured LLM provider, evaluate natural-language-to-SQL accuracy, test Supabase authentication or row-level security, or assess the deployed website. Those need separate adapters, credentials, and explicitly scoped staging tests.
