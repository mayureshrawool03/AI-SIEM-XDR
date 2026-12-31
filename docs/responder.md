# Host responder (Phase 3e-3)

Status 2026-11-27: **built and tested on synthetic data and this Mac; not deployed; verified on no real Linux host.** Design and decisions: [response-channel-design.md](response-channel-design.md). Nothing here runs unless you install it on a host you chose AND enable its one action in that host's own configuration.

## What it is
A separate, optional program (`backend/responder/responder_main.py`, built into **one file** by `scripts/build-responder.py`). It polls the ingest server (outbound HTTPS only; it opens no port). When the signer has signed a command for THIS host, it verifies it, collects **read-only triage**, sends it back as events and reports a verdict. The agent is unchanged and unprivileged; the responder is a second identity on the host.

Build: `python3 scripts/build-responder.py` -> `backend/responder/dist/kavach_responder.py` (standard library only; Python 3.8+; written without Python-3-only syntax so 2.7 should work, **not verified**: no 2.7 interpreter). The file embeds `siemcommon/cmdenv.py` (the same verifier the server's tests exercise) and the agent's command-line redaction (the shared redaction vectors run against the built file). The first lines name the SHA-256 of each source part.

## When it obeys
Only if **all** hold: the signature verifies against a public key in the responder's **own** configuration (never fetched from the server); the command names this responder; it has not expired (60 s clock tolerance); it has not been seen (recorded on disk *before* anything runs, so a restart cannot make a replay work; if the record cannot be written, nothing runs); the action is listed in **its own** `enabled_actions` (default: none); the parameters match the closed schema; and every requested section is in `allowed_sections`. Every refusal is reported with a reason from a fixed list.

## What it collects (`collect_triage`, sections)
Read from files; **no program is run, no shell**. A test checks the built file's syntax tree for any process-running call.
| Section | Source | Sent |
|---|---|---|
| processes | `/proc/<pid>/{stat,status,cmdline,exe}` | pid, ppid, user, name, exe, command line (**redacted on the host**), state, start time |
| sockets | `/proc/net/{tcp,tcp6,udp,udp6}`, `/proc/<pid>/fd` | protocol, state, addresses, ports, uid, owning pid and name (none if no process holds it; TIME_WAIT is counted, not listed) |
| logins | `/var/run/utmp` (current), `/var/log/wtmp` (last 50) | user, tty, host, address, pid, time |
| scheduled | `/etc/crontab`, `/etc/cron.d`, user crontabs, `.timer` units in `/etc/systemd/system`, `at` job names | schedule, user, command (redacted); units and at jobs by name |
| accounts | `/etc/passwd`, `/etc/group` | name, ids, home, shell, login-capable, uid 0, privileged groups. **Never `/etc/shadow`** |
| ssh_keys | `authorized_keys`, `authorized_keys2` of every account and `/root` | file owner, mode, mtime, key type, **SHA-256 fingerprint**, comment, options (redacted), forced command. **Never the key** |
| tmp | `/tmp`, `/var/tmp`, `/dev/shm` (top level) | name, type, size, mode, uid, time, executable, hidden. **No contents** |
Caps: `max_rows_per_section` (default 2000, per section), 25 s per section. Anything cut is said to be cut (`truncated`). The server redacts every text value again.

## Install (pilot hosts only)
1. Build the file; copy it to `/opt/kavach-responder/kavach_responder.py` (root-owned, mode 0755) and the server CA to `/etc/kavach-responder/ca.pem`.
2. Create `/etc/kavach-responder/config.json` from `backend/responder/config.example.json`: the ingest address, the signer's **public** key(s) exactly as `genkey.py` printed them, and **leave `enabled_actions` empty** until you have checked the host. Your configuration management owns this file; the server cannot change it.
3. In the console API, as a holder of `dispatch_response`: `POST /response/responders/token` with the host's asset id (typed twice to confirm). The token is single-use, valid for the hours you choose (max 24), shown once, and good for ONE responder on THAT host.
4. On the host: `kavach_responder.py --config ... --enroll TOKEN` (stores `identity.json`, mode 0600), then `--status` to see what is configured (no secrets).
5. Offline checks before enabling anything: `--collect processes,accounts,tmp` prints row counts for THIS host and sends nothing; `--check-command FILE` says whether a saved command would be obeyed here and runs nothing.
6. Install `backend/responder/kavach-responder.service` (review it: it is **unverified** on a real host), set `"enabled_actions": ["collect_triage"]`, start it. Use a few non-critical test hosts first.

## Operating it
* Kill switches: server `RESPONSE_DISPATCH_ENABLED=false`; on the host stop the service or empty `enabled_actions`; revoke the responder identity (ingest admin API) or remove the signer key from the host's config.
* Logs go to stderr/journal: refusals (with reason), failures, poll errors. No command content is logged.
* Rotating the signer key: add the new key to `pinned_keys` on every responder first, switch the signer, then remove the old one (see the design's rotation plan).
* A responder polls at most every `poll_interval_s` (5-300, default 15) and backs off on errors (up to 120 s) and on HTTP 429.

## What the server does with it
Events of family `response.result` travel `agent port -> ingest -> topic siem-raw-endpoint -> processor -> siem.events`. Ingest accepts them **only from a responder identity**, only for the one host it serves, and only for a command that was handed to that responder and has no verdict yet. The processor stores one `events` row per chunk (no typed table) and **never** touches the host's asset record. The results are readable in Threat Hunting / events by `family = response.result`; the console page for them is 3e-4.

## IMPORTANT: a bug found and fixed while building this
`process` and `network.connection` events (Phase 3a/3b) had **no Kafka topic mapping** in `siemcommon.config.FAMILY_TOPIC`, so a real ingest would have failed every such event with an internal error. The earlier tests went agent -> schema -> processor and never exercised ingest's routing, so they passed. Fixed here: a dedicated topic `siem-raw-endpoint` carries `process`, `network.connection` and `response.result`; a test now requires every schema family to have a topic, a creating line in `scripts/kafka-topics.sh` and a processor handler. **Before rolling out ingest/processor run `scripts/kafka-topics.sh`** (idempotent) so the topic exists; without it the new events cannot be consumed. This also means agent 1.6.0 auditd telemetry has **never** been through a real ingest until this fix.

## Verified, and not
* `backend/tests/test_responder.py` (88 tests; 69 without the `cryptography` package): the collectors on synthetic trees written to the documented formats (utmp checked by raw byte offsets, the fingerprint against the real `ssh-keygen`, socket addresses against the documented hex examples); configuration; the obey/refuse matrix with commands from the real signer; replay across a restart; failure paths; the built file (reproducible, embeds exactly the sources, standard library only, no Python-3-only syntax, executes nothing, redaction vectors). `test_responder_server.py` (13): the real ingest app and processor. 22 deliberate weakenings of the responder and 12 of the server changes were each caught (three responder ones survived the first time and led to new tests).
* Live (scratch ClickHouse, real ingest and signer and API; `response_dispatch_live.py`, 56 checks): the BUILT responder file enrolled itself, polled over real HTTP, obeyed a dispatched command, its events went through ingest and the real processor into ClickHouse, secrets were absent on the wire, the host's asset record was untouched, and the action completed.
* **Not verified:** any real Linux host (all parsers are from documentation), the systemd unit, TLS, Python 2.7, behaviour with thousands of processes or sockets (the caps exist but the time was not measured on a real host), the responder's load on a busy host. The livecheck's "host" is a synthetic file tree on this Mac; the responder refuses to run collectors on a non-Linux system.
