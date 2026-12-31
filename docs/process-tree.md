# Process tree (Phase 3c)

Shows a process with where it came from (ancestors), what it started (descendants) and the outbound connections each one made. Console pages **Processes** (`#/processes`) and **Process tree** (`#/process`),
and a *Process tree* button on the event page of every process start. API: `GET /api/processes`, `GET /api/process/tree`. Read only, permission `read`. Nothing here runs a response action.

## How the tree is built — and why every link carries a confidence
auditd records no process GUID, so the tree is **inferred from pid, parent pid and time**. A link is a likelihood, not proof. Each process is shown with a word saying how it was tied to the one above it:

| word | meaning |
|---|---|
| matched | one process with the parent's pid started before it, and nothing recorded says it ended first |
| ambiguous | several processes used that pid before; the newest one before the child was chosen. May be wrong |
| conflict | the parent's exit was recorded before the child started: the pid was reused. No link is drawn |
| parent not seen | no start of that pid in the data read (started earlier, never called exec, or not collected). No link is drawn |

Rules: a child is only ever linked to a process that started **before** it; children go to the process that owned the pid at that moment (a reused pid does not collect the wrong children);
a process that exec's again within 5 s under the same parent (`sh -c curl`) is one process with two images; connections belong to the process that owned the pid when they happened.
Limits: 8 levels down, 300 processes, 25 levels up (cut and reported). Window: `lookback_h` (default 24, max 720) above the process, `forward_h` (default 24, max 168) below it.

## Limits you must know
* A process that only **forked** (never exec'd) produces no record, so its children show *parent not seen* or, worse, a wrong *matched* parent that happens to share the pid.
* Exits are recorded only when the agent runs with `include_exit`. **Without exits a recycled pid cannot be detected**: the page says so. Turn exits on if you rely on the tree (more volume).
* Connections come from audit `connect` records: outbound only, no protocol, no local port. They are not network detection (NDR stays a separate system).
* Command lines are the redacted ones. The tree is only as complete as the audit rules you install (`docs/agent-auditd.md`).
* Many pid lookups per page (one per level). Fine on one host and one day of data; the pid indexes below keep it from scanning the whole window.

## Setup
Migration `034_process_tree_indexes.sql` (rollback `034_process_tree_indexes.down.sql`) adds bloom-filter indexes on `pid` / `ppid`. They cover new parts only; to index old data run `ALTER TABLE siem.process_events MATERIALIZE INDEX idx_pid;`
(and `idx_ppid`, and `siem.network_events` `idx_pid`) off-hours. Without the migration the pages still work, only slower on large hosts. Without migration 032 the API answers 503 `migration_required`.
Deploy: apply 034, rebuild **api** and **frontend**. No agent change.

## Verified
Unit tests: `backend/api/test/proctree.test.cjs` (22), `frontend/test/proctree.test.cjs` (6). Live on a scratch ClickHouse only: `backend/tests/proctree_live.py` (hand-written audit records → real agent reader → real processor → real tables → real route
handlers, 19 checks, including pid reuse) and `frontend/test/live/process_browser.cjs` (real API and console in headless Chrome, 15 checks). **Not** verified on real hosts, at fleet scale, or with real auditd output.
