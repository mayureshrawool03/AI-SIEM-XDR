# Response channel: design for review (Phase 3e)

Status 2026-11-27: design approved with your answers (below). **All four steps (3e-1 to 3e-4) are built and tested. Nothing is deployed, no image was built, and no real host has been commanded:** the responder was run only against synthetic file trees, and the console only against a scratch stack.

## Decisions already taken (by you)
* Commands are **Ed25519-signed, short-lived, single-use**, issued only **after four-eyes approval**.
* The signing key lives in a **dedicated signer service**.
* Execution is by a **separate, optional, root "responder"**; the existing agent stays unprivileged and is not changed.
* The **first release runs one action only: read-only triage**. Killing a process, locking an account and isolating a host stay manual (as today) until this channel has proved itself; each would be its own reviewed step.
* An AI model can never request, approve, sign or run anything.

## What exists today
`routes/response.js`: request, four-eyes decision (`approve_response`; the requester cannot approve their own request), then **a person does the action by hand** and records the outcome. The platform executes nothing. Agents only call out (events and heartbeats over TLS with a per-agent key); there is no way for the server to reach a host. The agent runs as an unprivileged user on Linux.

## Design

```
 analyst ──request──► API ──(four-eyes approval, as today)──► response_actions (ClickHouse)
                       │
                       │ "dispatch" (a person, permission approve_response, confirm)
                       ▼
                 SIGNER service ── re-reads response_actions (read-only) and re-checks everything itself
                       │ signed command (Ed25519, 5 min, one agent)
                       ▼
                 command queue (ingest, own table) ◄── responder polls outbound over TLS (no inbound port)
                                                          │ verifies signature, agent id, expiry, replay,
                                                          │ local allow-list, parameters
                                                          ▼ runs fixed collectors (no shell), caps output
                                                    result event ──► ingest ──► processor ──► console
```

### The command (signed bytes)
Canonical JSON (sorted keys, no spaces, UTF-8), prefixed with the domain string `KAVACH-CMD-v1\n` so a signature can never be reused for anything else (agent packages are signed with a different key and domain):
`{v, cmd_id, action, params, agent_id, asset_id, action_id, issued_at, not_after, nonce, requested_by, approved_by, key_id}`.
* `action` is a closed list (first release: `collect_triage`). `params` are a closed schema (first release: which sections, from a fixed list). **No free text, no command line, no path from the server is ever executed.**
* Bound to **one agent**: another host rejects it.
* `not_after` is at most 5 minutes after `issued_at`.

### Layers that each stop a bad command
| Check | By | Stops |
|---|---|---|
| Request exists, status approved, requester ≠ approver, target matches, not already dispatched | **signer**, by reading `response_actions` itself (a **read-only grant on that one table**; this is a correction to what I said when asking: it needs that grant so it does not just trust the API) | an API **bug**, a stolen user token or an accident asking for a signature on something nobody approved. **Not** a full compromise of the API: an attacker with the API's database write rights can write an approval row. Defeating that needs approvers to sign with keys the server never holds (the other option you were offered); this is the main residual risk of the chosen design |
| Dispatcher is a human with `approve_response` and typed the host name to confirm | API | accidents; any AI or service token (they do not hold the permission) |
| Signature verifies against a **pinned public key** (several allowed, by `key_id`) | responder | forgery, a rogue queue, a man in the middle |
| `agent_id` is its own; not expired by its own clock (60 s skew allowed) | responder | replay on another host, later replay |
| `cmd_id` never seen (kept on disk beyond the longest life) | responder | replay on the same host |
| `action` enabled in the **local** responder config (default: none) | responder / host owner | a server-side mistake; hosts you do not opt in can never be commanded |
| `params` match the closed schema | responder | injection |
| Fixed argv commands, no shell, time and size limits | responder | anything outside the collectors |

Single use is enforced three times: the queue hands a command out once, the responder remembers it, and it expires in 5 minutes.

### The responder (`kavach_responder.py`)
One file, stdlib only (Python 3.8+ and 2.7 like the agent), installed **only where you choose**, runs as root, off by default. It enrolls as its **own identity** (the existing enrollment flow, role `responder`), so a stolen agent key cannot fetch commands. It polls `GET /v1/responder/commands` (outbound TLS, same pinned CA as the agent). The Ed25519 verification is a small pure-Python implementation of RFC 8032 (the standard library has none); it is checked against the RFC test vectors and against Node's `crypto` (which signs for the signer's tests). Verification cost is measured, not assumed.

### Triage action (read-only)
Collects, with fixed commands and caps: running processes (pid, ppid, user, exe, command line, **redacted by the same redaction as the process telemetry**), listening and established sockets, logged-in users and recent logins, scheduled jobs (cron/systemd timers: names and commands), local account list (names, uid, shell: **no hashes**), listing of `authorized_keys` files (path, owner, key fingerprints: **not the keys**), and the `/tmp`, `/dev/shm` listing. **No file contents, no browser data, no memory.** Result is sent as events (new family `response.result`) in capped chunks, so it appears under the action in the console and in Threat Hunting. Anything cut is said to be cut.

### Lifecycle and audit
`requested → approved → dispatched → delivered → completed | failed | rejected_by_agent | expired | cancelled`. Every change is audit-logged (`response.dispatch`, `response.deliver`, …) with who, which host and which command id, and the responder's refusals carry their reason (bad signature, expired, wrong agent, replay, action disabled, bad parameters). The existing manual flow is unchanged and remains for every other action.

### Kill switches
Server: `RESPONSE_DISPATCH_ENABLED=false` (default **false**). Host: responder service stopped or `actions` empty. Key: remove it from the responder's pinned list (rotation uses two keys during the change). The signer key never leaves the signer's secret; the API cannot read it.

## What I will build, in steps (each needs your go-ahead)
1. **3e-1 Envelope and signer.** Canonical format, signer service, pure-Python verifier, tests against RFC 8032 vectors and Node, tamper / expiry / replay / wrong-agent / unapproved / self-approved cases, mutation-checked, benchmark.
2. **3e-2 Server side.** Migration (commands table and `response.result` family), queue and responder endpoints on ingest, API dispatch route, permission and audit, tests, scratch-ClickHouse live run.
3. **3e-3 Responder and triage collectors.** Offline self-test, collectors on synthetic command output, an end-to-end run on **this Mac only against the scratch stack** (Linux collectors will be verified from documented command formats, **not on a real Linux host**, as with auditd).
4. **3e-4 Console, docs, k8s.** Response page shows dispatch and results; manifests for the signer (network policy: ClickHouse read and API only); deployment checklist; threat-model notes.

## What this does NOT give you
No remote kill, lock or isolate; no shell; no file retrieval; no Windows or macOS responder in the first release (Linux first, as with auditd). It is verified on synthetic data and this Mac, not on your fleet. Its protection is only as good as the signer's key custody (a Kubernetes secret unless you choose an HSM or KMS) and clock sync on responders.

## Decisions recorded (your answers, 2026-11-27)
1. **Key custody:** a cloud KMS if one exists; otherwise a **Kubernetes Secret for the pilot**, with encryption at rest and a rotation plan, moving to KMS later. I found no cloud KMS configured anywhere in this repository, so the plan is the **Secret**. Two things are yours to confirm, because I cannot see your cluster: that **etcd encryption at rest is enabled**, and that only the signer's service account can read that Secret (the manifests will restrict it by namespace, service account and RBAC; they cannot prove the cluster's own settings).
2. **Pilot:** a few non-critical test hosts first; expand after validation. A host is commanded only if you install the responder on it and enable the action in its local config.
3. **Permission:** a new **`dispatch_response`**, separate from `approve_response`. It is held by **super_admin only** until you grant it to someone (nobody gets it by default through a role they already have). **The dispatcher must be a different person from the approver**, and the signer enforces that from the stored records (a person may be both requester and dispatcher). Tell me if your team is too small for that rule; the alternative is to allow it and rely on the audit record.
4. **Retention:** results follow `ENDPOINT_RETENTION_DAYS` (default 30). Response requests, approvals, dispatches and outcomes (`response_actions`, the new commands table and the audit log) are **not** given a TTL by this work: keep them as long as your compliance period requires. Tell me the period if it should be enforced rather than assumed.

## Key rotation plan (signer key)
* Each key has a `key_id`. Responders pin a **list** of public keys, so a new key is added to every responder first, then the signer is switched to it, then the old key is removed: no moment where commands stop working.
* Routine rotation every 6 months (your policy may say otherwise), and **immediately** if the secret may have been read (any access to the Secret outside the signer, a cluster compromise, a departed administrator who could read it). Emergency: remove the key from the responders' pinned lists and set `RESPONSE_DISPATCH_ENABLED=false`; outstanding commands die within 5 minutes anyway.
* The public keys are distributed with the responder's own configuration (your config management), not fetched from the server, so a compromised server cannot swap them.
* Moving to KMS later changes only where the signer gets signatures from; the command format, the responders and the keys they pin stay the same.

## 3e-1 as built (2026-11-27)
**Files:** `backend/services/common/siemcommon/cmdenv.py` (format, strict pure-Python Ed25519 verifier, the host's decision), `backend/services/signer/` (`signer_core.py` decision + key + ledger, `signer_app.py` HTTP front, `genkey.py`, `requirements.txt`), tests `backend/tests/test_cmdenv.py`, `test_signer.py`, benchmark `cmdsign_bench.py`.

**Behaviour, as tested**
* The verifier follows RFC 8032 and is strict: it refuses a non-canonical S (signature malleability), a non-canonical point encoding and a small-order public key. It matches the RFC test vectors, 60 random signatures by the `cryptography` library, and **25 signatures each way against Node's crypto**.
* A host's decision order is: shape, pinned key, **signature**, and only then agent, clock (60 s), lifetime (≤ 300 s), locally enabled action, parameters, replay. A command that fails any check before the replay step is not consumed. Every refusal has a named reason.
* The signer re-reads the stored action, signs only an approved `collect_triage` that a person other than the requester approved (an automatic low-impact approval is refused), where the dispatcher is not the approver, the approval is under 24 h old, the target is one host with a registered responder, and the signing rate is under 20 a minute overall and 6 an hour per host.
* One command per action, ever: the ledger (SQLite, `synchronous=FULL`, unique action id) is written **before** the signature leaves, survives restart, and six racing signers produced exactly one command. If signing fails the claim is released.
* A failed lookup is an error, never a signature. Dispatch is off unless `RESPONSE_DISPATCH_ENABLED=true` (read at start: changing it means restarting the signer).
* The key file must be mode 0600 and is never overwritten; the secret is not in commands or logs (tested).

**Operating it (pilot)**
```
python3 backend/services/signer/genkey.py /secure/path/signer.key     # prints key_id and the PUBLIC key for responders
```
Create the Kubernetes Secret from that file and delete the file. Environment of the signer: `SIGNER_TOKEN` (32+ characters, shared with the API), `SIGNER_KEY_FILE`, `SIGNER_LEDGER` (on a persistent volume: losing it loses the "once" guarantee), `RESPONSE_DISPATCH_ENABLED`, `CLICKHOUSE_URL`, `CH_SIGNER_USER` / `CH_SIGNER_PASSWORD` (SELECT on `siem.response_actions` and `siem.assets` only; the grant and migration come in 3e-2).

**Measured (this Mac, synthetic):** a host verifies a command in about 4 ms (a forged signature costs the same, so an attacker can make a host spend ~4 ms per poll, negligible); the signer takes about 0.2 ms per command (0.6 ms over HTTP). `cmdsign_bench.py`.

**Not verified / limits**
* **Python 2.7:** the verifier avoids Python-3-only syntax (checked by a test) but no 2.7 interpreter was available.
* **Not built yet:** the ClickHouse grant and user, the asset-to-responder registration (`<agent>-resp` identity: until 3e-2 nothing resolves, so the signer signs nothing in production), the command queue and endpoints, the API route and `dispatch_response` permission, the responder, the triage collectors, the console and the k8s manifests. `collect_triage` must also be added to the response catalog as an action that needs four-eyes approval (today's `collect_forensics` is auto-approved and the signer refuses it).
* The signer's `ClickHouseReaders` is tested with a fake client only; it is run against a real ClickHouse in 3e-2.
* The signer image and manifests are 3e-4. The `cryptography` package must be installed to run the signer tests (`pip install -r backend/services/signer/requirements.txt`); without it they are skipped, not passed.
* Mutation check: 28 deliberate weakenings of the verifier and the signer (a removed check, a changed limit) were each caught; two survived the first time, and tests were added for both.

**Tests:** `PYTHONPATH=... python3 -m pytest -q backend/tests/test_cmdenv.py backend/tests/test_signer.py` (107 with the library).

## 3e-2 as built (2026-11-27): the server side
**Files:** ingest `services/ingest/respqueue.py` (+ endpoints in `app.py`), migration `035_response_commands.sql` (+ rollback, `grants/response_commands.{grant,revoke}.sql`), `migrate.py` (optional user `siem_signer`), API `src/respcmd.js` (+ routes in `routes/response.js`, permission in `auth.js`), the signer's responder lookup. Tests: `test_respqueue.py` (40), `test_response_commands_deploy.py` (6), `api/test/respcmd.test.cjs` (22), live `backend/tests/response_dispatch_live.py` (43 checks, scratch only).

**What exists now**
* **Responder identity.** A new token kind `responder` on ingest: single use, at most 24 h, and its `scope` is the ONE host (asset id) it serves. Enrolment is the existing flow; the identity is `kind = responder`, separate from the host's agent key. Created from the console API by `dispatch_response` holders (the host's id typed to confirm; the host must exist and be a host); the token is shown once and never audited.
* **Queue (ingest, SQLite beside the agents).** `POST /v1/admin/commands` (admin port, API only) accepts a signed command only if its shape, lifetime and parameters are valid and a live responder serves exactly that host with that agent id. `GET /v1/responder/commands` (agent port) hands a responder its commands **at most once** (a conditional UPDATE, tested across two processes sharing the file); `POST /v1/responder/results` lets only that responder report, once. A responder may send **no events** yet (the allow-list is empty until 3e-3). Ingest does not verify signatures and is **not trusted**: the responder does.
* **Signer lookup.** The signer asks ingest "which responder serves this host" with its own narrow token (`INGEST_SIGNER_TOKEN`), which opens that one read-only question and nothing else (tested against every other admin path).
* **Permission `dispatch_response`**, separate from `approve_response`, **super_admin only**. Routes: `POST /response/actions/:id/dispatch`, `GET /response/actions/:id/command`, `GET /response/channel`, `GET /response/responders`, `POST /response/responders/token`.
* **Catalog.** `collect_triage` is high-impact, so it needs a second person's approval before dispatch, and a third (the dispatcher, different from the approver, enforced by the signer) to send it. The existing manual actions, including `collect_forensics`, are unchanged.
* **Dispatch flow.** Kill switch `RESPONSE_DISPATCH_ENABLED` (default off) -> typed host id -> the signer signs (or refuses, with its code passed through) -> the signed command is **recorded first** in `siem.response_commands` (no TTL) -> handed to ingest -> the action shows `dispatched`. If ingest is down the signed command is kept (`push_failed`) and **the same command** can be retried until it expires; nothing is signed twice. If it cannot be recorded it is not sent.
* **What comes back.** The API reads state back from ingest (on opening an action's command, and every 30 s when dispatch is on) and updates the record and the action: `completed`, or `failed` with a plain reason (host refused it and why, expired unfetched, started and failed, no result). A failed or expired command ends the action: it must be requested again. **There is no automatic retry and no re-sign**, by design.
* **Audit.** `response.dispatch` (ok / denied / error, with the command id, host, approver; never the signature), `response.responder_token`.

**Live result (scratch, real ingest, signer and API; plain HTTP on 127.0.0.1).** An approved action was dispatched; the HOST-side verifier accepted the delivered command; the same command was refused as a replay, by another host's responder, with the action disabled locally, after any change and under a wrong key; a second poll returned nothing; the record and action followed the responder's report. Refused by the real signer or API: approver = dispatcher, approved by its own requester, automatic approval, not approved, host without a responder, an action this release cannot send, an analyst. Even with the action record rewritten back to "approved", the signer's own ledger refused a second signature.

**Deployment (nothing done):** apply migration 035; rebuild **ingest**, **api** and the migrate image; optionally create the `siem_signer` user (`CH_SIGNER_PASSWORD`) or run the grant file on an external ClickHouse. New settings: ingest `INGEST_SIGNER_TOKEN`; API `SIGNER_URL`, `SIGNER_TOKEN`, `RESPONSE_DISPATCH_ENABLED`; signer see above. The signer's image, manifests and network policy are **3e-4**; until then dispatch stays off and the new routes answer "switched off". Rollback of 035 deletes the command record: export it first.

**Not verified / limits**
* No real responder program or host (3e-3); no TLS between the parts in the live run; one ingest replica assumed (the queue is in its SQLite file: with several replicas a command must reach the replica the responder polls; a shared store is a 3e-4 / Phase 10 question).
* The approval rows in the live run were seeded as the existing `decide` route writes them; that route has its own tests. A full compromise of the API's database rights can still forge an approval (see the design table).
* `no_result` appears 30 minutes after delivery with no report; the console wording and pages are 3e-4. No UI exists yet for any of this.
* The API's 30-second read-back runs in every API replica (the writes are idempotent).
* Mutation checks: 19 weakenings of the queue and ingest changes (one survived until a two-process test was added) and 22 of the API module were each caught.

## 3e-3 as built (2026-11-27): the responder
Operating guide, collectors, install and verification: **[responder.md](responder.md)**. Source `backend/responder/` (+ `scripts/build-responder.py`, which builds ONE file embedding the verifier and the agent's redaction). New event family `response.result` (schema, processor handler, ingest rules: responder identity only, one host, only for a delivered command). Tests `test_responder.py`, `test_responder_server.py`; live check extended to 56 checks.

Design changes made while building it, for your review:
* **No program is ever run.** The design said "fixed argv commands"; the collectors read `/proc`, `/etc`, `utmp` and a few files directly instead, so the responder has no process-execution code at all (a test checks this on the syntax tree).
* **Ingest refuses `response.result` from anything but a responder identity** (found by a test: a plain agent could otherwise forge results for a command).
* **A dedicated Kafka topic `siem-raw-endpoint`** for process, connection and result events, and a **bug fix for 3a/3b**: those families had no topic mapping, so real ingest would have returned an error for every process event (the earlier end-to-end tests skipped ingest). See responder.md.
* The responder keeps its own replay record on disk and **fails closed** if it cannot write it.

## 3e-4 as built (2026-11-27): console, signer deployment, network policy
**Console (Response Actions page).** New files `frontend/public/respcmd.js` (wording and decisions, no DOM) and `respcmdpage.js` (pages, text nodes only); a few lines in `app.js`.
* **Buttons only where they can work.** On an *approved* host-triage action, a person with `dispatch_response` sees **Send to host…**; the approver is told that a different person must send it (the signer enforces it; the console only explains). Anyone sees **Host triage…** once an action is sent, finished or failed. Other actions are untouched and still go through the manual flow.
* **Dispatch dialog.** Names the host, who requested and who approved; says what will happen (one signed command, 5 minutes, once, nothing changed on the host, no file contents, hashes or keys); seven section checkboxes; **the host id must be typed exactly** (a near miss, a different case or a trailing space does not enable Send). Refusals from the signer or API are shown as a sentence a person can act on; a test fails if the backend gains a refusal code, a host-side reason or a command state without wording.
* **Command view.** State with its meaning (waiting / with the host / done / refused by the host with the host's reason / failed / expired / no result), a countdown for a queued command, and, for people with `investigate`, the results by section with an honest line each (rows, *INCOMPLETE n of m parts*, truncated, rows dropped). Tables scroll sideways; at most 200 rows are drawn per section. A viewer sees the state but not the data, and is told why. Every view of results is audited (without the data).
* **Channel panel.** Is sending on, is the signer reachable and switched on, how many responders are enrolled, the responders with online / not seen / revoked, and (dispatch holders) a dialog that creates a single-use enrolment token and shows the install line once.
* **API additions.** `GET /response/actions/:id/results` (permission `investigate`), and the actions list now refreshes the few actions that are with a host before answering, so the page never shows "sent to the host" for finished work. Reading the results is bounded (2001 stored parts, flagged when exceeded).

**Signer deployment (all opt-in, nothing applied).** `backend/Dockerfile.signer` (production, clone-from-beta like the others) and `backend/services/signer/Dockerfile` (compose); its **own image**, so the signing library and key are in no other container (a test checks the library is in no other requirements file). `k8s/kavach/13-signer.yaml`: ConfigMap (dispatch **off**), a 1 Gi PVC for the ledger, ClusterIP service, one Recreate replica, non-root, read-only root filesystem, no service-account token, the key as a Secret mounted 0440 for the pod's group (the signer refuses any key file others can access). Network policy (`optional/networkpolicies.yaml`): only the API may reach it; it may reach only ClickHouse, ingest's internal admin port and DNS; ingest additionally accepts the signer on that port. `WITH_SIGNER=1 ./deploy.sh` checks the secrets. Compose: profile `signer`. `init-env.sh` generates `SIGNER_TOKEN` and `INGEST_SIGNER_TOKEN` long enough (the signer refuses under 32 characters). `k8s/kavach/README.md` has the steps in a safe order, **starting with the Kafka topic**.

**Checks.** Frontend 15 + API 32 tests for the new code, 17 static deployment tests (`test_signer_deploy.py`); 26 deliberate weakenings of the console logic and the new API code were each caught (two needed new tests). Live (scratch stack, real browser): the whole path through the console pages, 98 checks in `response_dispatch_live.py` with `frontend/test/live/response_browser.cjs`: the channel panel, the permission gates (an analyst sees no send button and no enrol button), the dispatch dialog (exact host id, section choice), the queued command with its countdown, the real responder obeying it, the results in the page (a host-supplied name that looks like HTML is shown as text and no dialog fires), redaction, fingerprints only, and a viewer's restricted view. Screenshots were read: that found and fixed clipped tables, duplicated notes, a clipped hint and badly wrapped section descriptions that the checks alone had not caught.

**Not verified / limits.** No image was built (Docker was not used) and no manifest was applied: the YAML parses and is checked against the code, but treat the first deployment as the test. `optional/networkpolicies.filled.yaml` is a generated snapshot: regenerate it. Key custody is a Kubernetes Secret (encryption at rest is yours to confirm). One ingest replica and one signer replica are assumed. The compose bind-mounted key keeps the host's owner: set `SIGNER_UID` to it. No responder has run on a real host; the page layout was checked in one browser (Chrome) at one width.
