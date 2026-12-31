# KAVACH — Kafka + ClickHouse + Node + Python agent + local AI

A local, Docker-Compose security-monitoring stack that **reuses Wazuh's decoders/rules** (v4.14 XML, via an adapter), stores everything in **ClickHouse** (no Elasticsearch/Wazuh Indexer in the event path), streams through **Kafka**, serves dashboards from a **Node.js API + UI**, collects with a **Python 2.7/3 agent**, and offers optional **local-Ollama** analyst assistance.

> **Status: local development / evaluation stack — not production-ready.** See [Limitations](#limitations) and docs/security.md.

## Repository layout
`backend/` (Python services, Node API, agent, ClickHouse migrations, schemas, ruleset, tests), `frontend/` (web console), `k8s/` (Kubernetes material and the deployment prompt), `scripts/`, `docs/`. Full map: docs/project-structure.md. Kubernetes: [k8s/README.md](../k8s/README.md). AI layer: docs/ai.md.

## Quick start
```bash
./scripts/up.sh            # creates .env (random secrets) + dev TLS certs, builds, starts, waits for health
./scripts/load-demo.sh     # clearly-labelled SYNTHETIC events through the real pipeline (~1 min)
open http://127.0.0.1:8480 # users: admin / analyst / viewer — passwords are in .env
```
Optional profiles: `docker compose --profile agent up -d agent-py3` · `--profile legacy` (Python 2.7.18 agent) · `--profile collectors` (Docker socket collector) · `--profile ai` (containerised Ollama) — enrollment tokens: `./scripts/make-token.sh agent|collector|generator [scope]` and pass via `AGENT_ENROLL_TOKEN`, `LEGACY_ENROLL_TOKEN`, `COLLECTOR_ENROLL_TOKEN` (see `.env.example`).

| Task | Command |
|---|---|
| Health | `./scripts/health.sh` · `docker compose ps` |
| Logs | `docker compose logs -f ingest processor writer api` |
| Load demo | `./scripts/load-demo.sh` (re-run after `down.sh --purge` to repeat the backfill) |
| Stop (keep data) | `./scripts/down.sh` |
| Stop + wipe volumes | `./scripts/down.sh --purge` |
| Tests | `python3 backend/tests/e2e.py` · `python3 backend/tests/ingest_checks.py [--outage]` · unit: `docker compose run --rm --no-deps -w /srv/tests --entrypoint "" migrate python -m pytest -q /srv/tests/test_units.py` |
| All checks (CI) | `./scripts/ci.sh` (stages: `static`, `python`, `node`; see docs/development.md) |
| Host unit tests (no Docker) | `PYTHONPATH=backend/services/common:backend/services/ai:backend/services:backend/services/processor AI_DIR=backend/services/ai python3 -m pytest -q backend/tests/test_*.py` (needs `pip install fastapi httpx requests jsonschema pytest`) · `(cd backend/api && npm test)` · `(cd frontend && npm test)` |
| Vulnerability data | imported automatically by the `feeds-worker` service (startup + every 24 h, `FEEDS_ENABLED`); `./scripts/feeds.sh status` · `run-once` · `check-schema` · `refresh` for manual use (docs/vulnerability-feed.md) |
| Regenerate panel docs | `node scripts/gen-panel-docs.cjs` |

Ports (all bound to 127.0.0.1): UI 8480, API 8481, ingest TLS 8482. Defaults avoid 8000/8123/9092. Needs ≈6 GB Docker RAM (ClickHouse 2 GB, Kafka 1 GB limits).

## AI (Ollama) setup
AI is optional; with it off/unavailable everything else works. Pick one:
- **Host Ollama (recommended on macOS — uses the GPU):** `ollama serve`, set `OLLAMA_URL=http://host.docker.internal:11434` in `.env`, `./scripts/pull-model.sh`, `docker compose up -d ai`.
- **Container:** `docker compose --profile ai up -d`, `./scripts/pull-model.sh`.
- **Kubernetes:** `k8s/kavach/10-ollama.yaml` runs Ollama and a one-time Job that downloads the model (see *When AI analysis does not work* below).
Model: `OLLAMA_MODEL` (default in `.env.example` `qwen2.5:3b`; `qwen2.5:0.5b` for tiny machines, lower quality). Disable: `AI_ENABLED=false`. Use: open an alert → *AI triage / summary / related-events*; browse on *AI Analysis*.

### When AI analysis does not work
Requirements: Ollama **0.5.0 or newer** (the request uses structured output), the model in `OLLAMA_MODEL` installed on that server, and `OLLAMA_URL` reachable **from the ai service** (not from your browser), with no path such as `/v1` or `/api`.

| Message on the recommendation page | Meaning | What to do |
|---|---|---|
| Model server offline | No connection to `OLLAMA_URL` | Start Ollama; check the URL, the service and any network policy |
| Model missing | Ollama answers, the model is not installed | `ollama pull qwen2.5:3b` on that server |
| Request failed | Ollama was reached; this request did not succeed (for example not enough memory, wrong address, old version) | Read the technical detail |
| Model requests are paused | Several failures in a row, background analysis included | Find the first failure in the ai log; wait about a minute |
| The model did not answer in time | `AI_TIMEOUT_S` passed | CPU is slow or busy. If Ollama runs under a CPU limit on a larger machine, it may start far more threads than the limit allows (`--threads` in its log, `nr_throttled` in `/sys/fs/cgroup/cpu.stat`): set `AI_NUM_THREAD` on `ai` to the limit. Otherwise raise `AI_TIMEOUT_S` (the API waits 10 minutes in total) or set `AI_AUTO=false` |
| AI service could not be reached / refused this API's token / did not accept the request | The problem is between the api and ai services | Check the ai pod, `AI_GATEWAY_URL`, `AI_SERVICE_TOKEN`, image versions |
| Replied, but nothing passed the evidence checks | The model works; its text was rejected | Try again |

Administrators see the technical reason under the message; it is also in **Administration > Audit log** (action `recommendation.ai`).

**Kubernetes (namespace `kavach`). Read-only checks:**
```bash
kubectl -n kavach get pods -o wide | grep -E "^(ai|ollama)"          # is Ollama Running? a Pending pod usually means the node name or folder in 10-ollama.yaml is wrong
kubectl -n kavach get endpoints ollama                              # empty: the service has no ready pod
kubectl -n kavach exec deploy/ollama -- ollama --version            # must be 0.5.0 or newer
kubectl -n kavach exec deploy/ollama -- ollama list                 # must show qwen2.5:3b
kubectl -n kavach exec deploy/ai -- printenv OLLAMA_URL OLLAMA_MODEL AI_ENABLED
kubectl -n kavach exec deploy/ai -- python3 /srv/ai/recommend_smoke.py     # the same request as the console, with made-up evidence
kubectl -n kavach logs deploy/ai --since=24h | grep -iE "ollama|recommendation"
kubectl -n kavach logs deploy/ollama --since=1h | tail -50
```
**Start or repair (these change the cluster):**
```bash
kubectl apply -f k8s/kavach/10-ollama.yaml                          # Ollama, its volume and service (check the node name and folder in the file first)
kubectl -n kavach scale deploy/ollama --replicas=1                  # if it was scaled to zero
kubectl -n kavach exec deploy/ollama -- ollama pull qwen2.5:3b      # model missing (the node needs internet access on port 443)
kubectl -n kavach rollout restart deploy/ai                         # after changing OLLAMA_URL, OLLAMA_MODEL or an AI_ setting in siem-config
```
**On a single machine:** `ollama serve` (leave it running), then `ollama pull qwen2.5:3b`.

## AI detection (shadow mode, optional, off by default)
**SOC Overview** (`#/soc`, docs/soc-overview.md) is an L1 analyst page built only from telemetry the platform collects: alerts needing attention, authentication activity, top hosts and users, high-signal events, network/application/container activity, trends, data-source health and review signals. Sources nothing collects (firewall/IDS, databases, cloud, OT) are labelled as not collected rather than shown empty; it is read-only and verified with fixtures only. **Agent deployment** (Administration › Agent deployment, docs/agent-deployment.md) is a tracked, short-lived *enrollment*, **not** remote installation (the repository has no remote-execution mechanism): it issues a single-use token and a command that must be run on the host, verifies the approved signed package by SHA-256, and can also be started from a typed IP address or hostname (checked against an explicit allowlist; an open port is never authorization; no remote install exists), and calls a deployment successful only after the agent checks in with the expected version and a healthy secure connection. Tested with fixtures and an in-process ingest; **host scripts not yet run on real hosts**. **System Logs** (`#/syslogs`, docs/system-logs.md) shows Windows System/Security, Linux journald/syslog/auth and macOS unified-log records next to per-host, per-source collection health (healthy, stale, denied, not found, disabled, never reported), so an empty result is never read as "healthy"; read-only, raw records need `raw_logs`, tested with fixtures and the demo generator only, **not yet run on a real Windows, macOS or systemd host**. **UEBA** (`#/ueba`, docs/ueba.md) reports when a user account or host behaves differently from its own history (failed-login bursts, new login source, unusual login hour, rare process, privilege spikes) with explainable baselines, score components and analyst feedback. It is statistical, not a verdict, needs no model, defaults to `UEBA_MODE=shadow`, and has only been verified with fixtures. An AI stage compares each host with its own history and lets a local model judge the difference (`AI_DETECT_MODE`: `off` / `shadow` default / `alerts`). In `shadow` its findings appear only on *AI Analysis > AI detections*; in `alerts` a finding that passes strict gates also becomes one bounded, AI-labelled alert. The **Wazuh rules stay on by default**; turning them off needs `WAZUH_RULES_ENABLED=false` **and** `AI_ONLY_ACKNOWLEDGED=true` (and nothing is deleted). Nothing the AI produces acts on any system. **Implemented and unit-tested; shadow-mode evaluation on real data has not been done, and it has never run against a live stack or a real model.** Design, rollout, evaluation and risks: [docs/ai-detection.md](ai-detection.md); detection inventory: docs/detection-sources.md.

## Detection rules
Built-in Wazuh, imported/written Wazuh and custom rules, with preview, history and optional Ollama help: [docs/detection-rules.md](detection-rules.md). Needs migration 026.

## Documentation
Architecture · Kafka topics · Event schema · [Agent (2.7/3, install, TLS, migration)](agent.md) · Dashboards & panel reference · Security & AI safety · Wazuh reuse/incompatibilities · Kubernetes · Vulnerability feed · [AI detection](ai-detection.md) · Threat Hunting · UEBA · [Threat Intelligence](threat-intel.md) · SOC overview · System Logs · Agent deployment · Backup & restore · CSV export · Metrics · Asset criticality · Rule suppressions · Slack alerts · [OWASP Top 10 mapping](owasp-mapping.md) · [MITRE ATT&CK](mitre-attack.md) · [Guided remediation](guided-remediation.md) · [Integrity Monitoring](integrity-monitoring.md) · [Incident investigation](incident-investigation.md) · Development & CI

## Host Overview
Hosts > a host > **Overview** shows identity, the agent's own report, what is stored for each data type, log source health, recent activity and collection issues.
"Enabled" means a collector is switched on, not that it is working.

**Resource usage** (CPU, memory, system disk, network) needs **agent 1.3.0**, **migration 023** (`db/clickhouse/migrations/023_agent_metrics.sql`, no new grant) and an updated processor, API and UI.
Only the latest reading is kept. A figure the agent cannot read shows "Not reported" with the reason. Turn it off with `"resource_metrics": false` in the agent config.
Updating an installed macOS or Linux agent keeps its identity: replace `/opt/siem-agent/siem_agent.py` and restart the service.

Heartbeat details (enabled collectors, uptime, send counters) need **migration 022**. docker compose applies it. On an external ClickHouse run
`db/clickhouse/migrations/022_agent_status.sql`, then `db/clickhouse/grants/agent_status.grant.sql`. Rebuild and restart the processor, writer, API and UI; agents need no change.
Until the table exists the writer skips only these rows and the page says the details are unavailable. Rollback: `db/clickhouse/rollback/022_agent_status.down.sql`.

## Enrolling many devices

One **enrollment token** can register a limited group of devices (1-100, valid 1 hour to 7 days). Create, follow and cancel tokens in **Administration > Agents & enrollment**, or let a script do it. A token for more than one device is reviewed before it is made; anyone who holds it can register a device until it is used up, expires or is cancelled. Cancelling does **not** revoke devices already registered (revoke those as agents). Every create and cancel is in the audit log; the token itself is never stored or logged. Needs the new **ingest, API and UI** images; no database migration.

Build the enrollment kit first: `sh scripts/make-enroll-kit.sh --server https://agents.example.com:8482 --ca server-ca.pem`.

**Server name that devices cannot look up:** add `--server-ip`, for example `--server https://agents.kavach.example.com:8482 --server-ip 10.40.100.171`. The one enrollment script (`enroll.sh` / `enroll.ps1`, used by every method below) then adds `10.40.100.171 agents.kavach.example.com` to the device's hosts file:

- only after the server's certificate has been verified for that name (through the IP) and a token is available; `--check` changes nothing;
- once: a correct line is left alone; a line the script added earlier gets the new IP; a line **someone else** added with another IP is never changed, and the script stops and says so;
- the previous file is kept as `hosts.kavach-backup`. Uninstalling the agent does not remove the line.
- Already enrolled machines: `sudo sh enroll.sh --hosts-only` (Windows: `.\enroll.ps1 -HostsOnly`). Rollout tools skip enrolled machines, so they do not repair them. If the IP changes, rebuild the kit and run this on each machine (or use internal DNS instead, which needs no change on devices).


| Rollout | How |
|---|---|
| By hand | Create the token in the console; run `sudo sh enroll.sh` (Windows: `.\enroll.ps1`) and paste it when asked. |
| SSH (Linux, macOS) | `python3 scripts/rollout.py --console https://... --user admin ssh --hosts hosts.txt --kit dist/siem-enroll-kit.tar.gz` (first try with `--check`: no sign-in, nothing installed). Makes a token for exactly the hosts that pass, installs, cancels the token. Needs key-based SSH and passwordless `sudo` (or a root login with `--no-sudo`). |
| Ansible | `export KAVACH_ENROLL_TOKEN="$(python3 scripts/rollout.py ... token --devices N --hours H)"`, then `ansible-playbook -i inventory.ini scripts/ansible/enroll.yml`; cancel the token afterwards. |
| Jamf / macOS MDM | `scripts/mdm/jamf-enroll.sh`, token in script parameter 4. |
| Intune / Windows MDM | `scripts/mdm/intune-enroll.ps1`, token pasted into the uploaded copy only (never commit it). |

- The console password is typed (hidden) or read from `KAVACH_PASSWORD`. The account must be an administrator.
- More than 100 devices: split into batches.
- The registration endpoint allows 60 attempts at once from one source address, then 1 per second. Behind one office NAT or proxy, push MDM policies in batches of 50 or fewer.
- Machines that already have an agent are skipped, so rollouts can be re-run. After a failed install, run the uninstaller with `--purge` on that machine before retrying.
- Who can see a token: SSH rollout pipes it to the remote root shell (not in command lines). With Ansible, Jamf and Intune, administrators of that tool or local users may be able to see it while the install runs; the use limit, short validity and cancelling bound the risk.

## Recommendations

Explore > **Recommendations**: a prioritized list of what to look at, with filters (severity, category, blast radius, affected asset, status, time range) and one page per item: why it matters, severity and confidence with their basis, evidence links, blast radius, remediation steps, status, optional AI hypotheses and history.

- **How they are made:** fixed rules in `backend/api/src/recommend/` over stored data, computed on request (cached 60 s per API replica). Categories: open incidents (medium+), credential-access alerts, other high/critical alerts (both skip alerts triaged resolved/false positive and those in a listed incident), threat-feed matches, vulnerabilities (open critical/high/known exploited), risky listening ports, Docker/Kubernetes checks, high-severity file changes, silent hosts and unreadable log sources, waiting response actions, UEBA anomalies (shown as **unconfirmed**). At most 25 per category are listed; the page says how many more there are.
- **Blast radius:** *known* = named in the evidence. *Possible* (estimate) = linked in stored data: same personal account active elsewhere, same source address, a connection in the latest snapshot (last 24 h), and other exposed services on known hosts. Shared accounts (root, SYSTEM...) never link hosts. **Application/service dependencies, firewall rules and reachability are not collected**; each item lists what is unknown.
- **Data used:** the page shows which sources had data, had none, or could not be read. A failed source is never shown as "no problems".
- **Priority:** severity, then activity before weaknesses, confidence, blast radius, newest evidence.
- **Status:** new, in progress, resolved, dismissed (note required for the last two). Needs migration `024_recommendation_actions.sql` and `grants/recommendations.grant.sql`; without them the list works and says statuses cannot be saved. If evidence grows after resolve/dismiss, the item says so; an item the data no longer produces stays listed while it has a status.
- **AI (optional, on demand, permission `ai`):** uses the platform's own Ollama model (`OLLAMA_MODEL`, `qwen2.5:3b`) through the AI service's shared client, so `AI_NUM_CTX`, `AI_TIMEOUT_S` and `AI_MAX_CONCURRENT` apply. It runs in the background (the page checks every 4 s), so web proxy timeouts do not cut it off; without migration 024 it answers on the same request instead. To try your real model with made-up evidence: `kubectl -n kavach exec deploy/ai -- python3 /srv/ai/recommend_smoke.py` (add `--raw`, `--runs 3`). The API sends only what the page shows to the AI gateway (`POST /v1/recommendation`, `services/ai/recommend_llm.py`). Statements without a supplied citation, naming anything not in the evidence, claiming success/failure, or reading as commands are removed. AI text never changes severity, status or blast radius. The checks are pattern-based and cannot catch every mistake. Deploy the new AI image to use it.
- **Response actions:** only the existing request workflow, only for targets in the evidence, after a review dialog and typing the target. **Nothing is executed.** High impact still needs a second person. Audit log: `recommendation.status`, `recommendation.ai`, `recommendation.response_request`, `response.request`.

## Slack notifications for findings
Posts new findings to Slack, **one message for each affected host**. Default threshold: high and critical. Console: **Administration > Slack notifications** (administrators only). **Off until you switch it on.**

**Set up, in this order**
1. In Slack, create an *incoming webhook* **for `#team-secops`**. A webhook posts only to the channel chosen when it is created: `NOTIFY_SLACK_CHANNEL` is a label shown in the console and cannot redirect messages.
2. ClickHouse (as admin): `migrations/018_slack_outbox.sql` + `grants/slack.grant.sql` (if not done), `migrations/024_recommendation_actions.sql` + `grants/recommendations.grant.sql`, `migrations/025_slack_findings.sql` + `grants/slack_findings.grant.sql` (all under `db/clickhouse/`).
3. Give the webhook to the AI service only, as the secret `NOTIFY_SLACK_WEBHOOK_URL`. Kubernetes: put it in the Secret `siem-slack` (namespace `kavach`), reading it from a file or a hidden prompt so it stays out of shell history:
   `read -rs HOOK && printf %s "$HOOK" | kubectl -n kavach create secret generic siem-slack --from-file=NOTIFY_SLACK_WEBHOOK_URL=/dev/stdin; unset HOOK`
4. Set `PUBLIC_BASE_URL` (the link in each message), then deploy the new **ai**, **api** and console images and restart them.
5. In the console press **Send test message**, check the channel, then enable, choose the threshold and **Review and save**.

**Settings** (saved in `siem.slack_settings`, audited): threshold (critical; high and critical; medium and above; all), judged per host; categories; cooldown per finding and host (1-168 h, default 12); messages per hour (1-200, default 20; the rest wait, most severe first); updates on/off. One finding on many hosts makes many messages.

**One host per message.** For each finding the API reads rows **of that host only** (`backend/api/src/notify/hosts.js`): its own severity, accounts, addresses, CVEs, files, counts, times and blast radius. The finding's combined summary and evidence are never copied. Another host appears only by name, with the stored link: another host in the same incident, the same threat-feed indicator, ownership of a destination address, or (marked as an estimate) a possible connection. A finding that names no monitored host (for example a request to block an address) is **not posted**; "Check findings now" says how many. If a category's per-host rows cannot be read, nothing is sent or recorded for it and the check names it.

**Duplicates.** The key is the finding ID plus the host ID. It is posted once. It is posted again, marked UPDATE, only if it **materially changes on that host**: higher severity, or a new account, destination address, affected item (CVE, rule, port, file, resource), linked host, or its first source address. More events, newer times and further source addresses are not changes. Updates wait for the cooldown; a change during it is posted afterwards. A value that leaves and returns is not new. Resolved or dismissed findings are not posted. What already exists when you switch on (or when a data source first becomes readable) is recorded, not posted; **so is everything that exists at the first check after upgrading from one message per finding.** While this is on, the earlier incident-only alerts pause.

**Each message** is headed `KAVACH SECURITY ALERT: CSIRT-FIN THREAT INTEL` (the same heading for every category, vulnerabilities included) with severity and its supporting indicator, finding ID, category, then ATTACK SOURCE, TARGET SERVER, ATTACK DETAILS (including this host's known and possible blast radius) and INVESTIGATION, and a link to the finding (the finding page shows all its hosts). What is often unavailable:

| Field | Where it comes from |
|---|---|
| Destination IP, port, protocol | The host's alert, incident or indicator-match records. Port and protocol only when a log decoder stored them; an HTTP method is not treated as a protocol. For an exposed service it is the listening port. Otherwise "Unknown" |
| Threat intelligence | The platform's loaded IP indicators and allow list, checked when the record is built. Otherwise "Not checked" with the reason |
| Ownership | Only when another monitored host reports that address. No WHOIS data is collected |
| Baseline | Only behaviour (UEBA) findings have one |
| MITRE technique | Only as recorded by a rule for this host, marked unconfirmed |
| Firewall action | Always "Not available": firewall decisions are not collected |
| Attack success | Always "Not established": no collected data confirms it |

Missing values read "Unknown" or "Not available". Text from logs is secret-redacted and escaped, so it cannot mention anyone or create links (redaction is pattern-based: it cannot guarantee that every secret in a log line is recognised).

**Delivery.** `sent` only when Slack answers `ok`. Otherwise it is retried with back-off, then shown as *Gave up* with the error and a retry button. Delivery is at-least-once: after a crash mid-send a message can arrive twice, marked "possible duplicate". A failed test message is not retried. The webhook is never stored in the database, returned to the browser or logged.

**Timing and limits.** The API reads the findings every `NOTIFY_FINDINGS_INTERVAL_SEC` (default 120, 30-3600) over the last 7 days and hands host records to the sender in batches of 500; the sender runs every `NOTIFY_SLACK_INTERVAL_SEC`. At most the 500 highest-ranked findings per category are read (some sources return fewer: 200 vulnerability packages, detection rules and indicators); the check result says when more were left out of a category. A finding that first enters the list later is treated as new, even if it is older.

**Deploy the AI and API images together** (and the console image). Each refuses the other's older format rather than posting combined or repeated messages.

## Configuration assessment and remediation guidance
Endpoint security > **Configuration Assessment** covers failed checks on **Linux and Windows servers** (agent 1.5.0+), **Docker** containers and **Kubernetes** objects, with filters per platform and which platforms really send data. Each finding has its own page: observed and expected values, evidence and times, a five-step plan (confirm, assess, apply, prepare and roll back, verify), official sources, optional AI suggestions from the local Ollama model, step marks and feedback. A finding reads *fixed* only when a **later scan** shows it; marking a step verifies nothing. KAVACH changes no system.

Needs **migration 027** (+ `grants/config_assessment.grant.sql` on an external ClickHouse), new **ingest, processor, writer, ai, api and ui** images, and agent 1.5.0 for servers. Retrieving official pages is off by default (`GUIDANCE_SOURCE_FETCH`). Details: [docs/configuration-assessment.md](configuration-assessment.md) and [guided remediation](guided-remediation.md).

## OWASP Top 10:2025
Threat intelligence > **OWASP Top 10**: the only edition is **OWASP Top 10:2025**, and there is nothing to configure. The page lists every mapped finding (category, host, severity, mapping confidence, direct or inferred, status, evidence, time, source records) and each category's state: *evidence found*, *no matching evidence found*, *data is stale*, *not monitored*, *data unavailable*. None means secure. Each finding has a full detail view (also shown in the alert drawer): IDs, times, why it was raised, evidence and source values, known and potential blast radius, related records, guidance, references and what is missing.

**Slack** (optional): Administration > Slack notifications > *OWASP Top 10:2025 alerts*: choose severities and statuses. Off by default; needs migrations 018 and 025.

No new migration, grant or setting. Rebuild and deploy the **api**, **ai** and **ui** images. Mappings, limits, Slack rules and how to change them: [docs/owasp-mapping.md](owasp-mapping.md).

## Which page is for what
| Page | Purpose |
|---|---|
| Overview | Posture at a glance: what is covered and where the findings are |
| SOC Overview | The shift view: what needs attention now, and whether the data can be trusted (it keeps its warning) |
| Security Events | Search, triage and analyse. *Trends* holds what was only on the former Overview > Alert activity tab (period comparison, weekday × hour in UTC, events by source and volume, exposure heuristic) |
| Data Health | Pipeline services (up, down or **unknown**: Kafka is only known when the ingest service tests it), data sources and coverage (formerly SOC Overview tabs), and links to the other health views. Pages where missing data changes a result keep their own warnings |
| Incidents / Investigations | Incidents are grouped automatically by the correlation engine. Investigations (a Security Events tab) are cases an analyst creates. Closing one does not change the other |
| Response Actions | Requests, approvals and recorded outcomes (formerly a Security Events tab). Nothing is executed |

Old addresses redirect (`#/overview?tab=activity`, `#/security-events?tab=response`, `#/soc?tab=health|coverage`). No migration. Deploy the **API** and **UI** images together (the Data Health states come from the new API; with an old API they read "Unknown").

**Old deployment routes.** `GET /deployments/meta`, `GET /deployments/targets`, `POST /deployments/target` and `POST /deployments/plan` are no longer called by the console. They are kept, and each call logs `legacy_route_used` (route, user, user agent) in the API log. Remove them only after a few weeks of logs (and the ingress access log) show no use.

## MITRE ATT&CK, guided remediation and Integrity Monitoring
- **MITRE ATT&CK** ([docs/mitre-attack.md](mitre-attack.md)): techniques and sub-techniques with the reason for each mapping, coverage that separates detection, telemetry and "no detection", and unmapped records. The bundled map records no version (`ATTACK_VERSION` states it). Missing alerts never mean a technique cannot occur.
- **Guided remediation** ([docs/guided-remediation.md](guided-remediation.md)): per finding, verified data, ordered steps, temporary mitigations, stored advisory links and an optional AI explanation (local Ollama `qwen2.5:3b`). Nothing is patched or run. Finding status changes now require confirmation.
- **Integrity Monitoring** ([docs/integrity-monitoring.md](integrity-monitoring.md)): per-host monitoring state, baseline comparison per change, human review (approved / unexplained / unknown), related alerts and incidents. **Agent 1.4.0** reports its scans and no longer reports files as deleted when it merely could not check them.

The API needs the processor's `WAZUH_RULES_ENABLED` and `AI_ONLY_ACKNOWLEDGED` so MITRE and OWASP do not count switched-off rules; `scripts/build-mitre-map.py` records the ATT&CK version when the map is rebuilt from a MITRE release ([docs/mitre-attack.md](mitre-attack.md)).

No migration (AI results and reviews use the table of migration 024). Deploy **api, ai, processor and console** images; then roll out agent 1.4.0 or later.

**Agent 1.4.2 and System Logs status:** a macOS log pass that reaches `max_events_per_cycle` now continues from the last record it sent (earlier agents skipped the rest of the window for good) and shows *limited, catching up* meanwhile. **Lagging** is judged from records stored in the last `SYSLOG_LAG_WINDOW_MIN` (60) minutes; the 24-hour figure is shown for information. A source's first poll is saved at once, so a restarted agent no longer shows *never polled* for minutes. **Stale** still means the agent stopped reporting (asleep, off, offline or stopped). Needs the **api, processor and console** images; agent 1.4.2 on Macs.

**Agent 1.4.1, Windows event collection:** long event-ID lists are read in several queries (without skipping records at the batch limit); each event is parsed on its own (characters XML does not allow are replaced; a record that still cannot be read is skipped, logged by record number in `agent.log`, and marks the source *limited* or *error* until the agent restarts); a cleared or reset log is detected and read from its start; event ids include the event time, so reused record numbers do not replace stored events. For PowerShell and Defender these problems appear only in `agent.log`. Tested against a stand-in `wevtutil` only, **not on real Windows**.

## Reports

Security operations > **Reports**: choose a period (presets or a custom range in IST, up to 92 days) and optional filters (hosts, alert severity, event types, incident status), generate, preview, download a PDF. The console has no demo-data choice: reports include all stored data, and the report's filter table says so. Any signed-in role with `read` can use it; each PDF download is written to the audit log (`report.pdf`). No database migration, new package or configuration is needed. Deploy the **API** and **UI** images.

- **Sections:** security events, alerts, incidents, affected hosts, agent activity, response actions. Each filter's effect is listed in the report ("Applied filters").
- **Time basis:** events and alerts by their time; incidents by latest activity; response actions by request time. Triage, incident and action statuses are as stored when generated. Agent status, version and last check-in are current values only (heartbeats are not stored one by one).
- **Zero, no data, not available:** `0` = stored data was searched and nothing matched. "No stored data" (shaded in charts) = before the oldest stored record. "Not available" = the query failed; the report is marked incomplete. Report queries tell ClickHouse to fail rather than return a cut-off result.
- **Long lists:** counts and charts cover everything; tables list a limited number of rows (60 alerts, incidents and response actions; 80 hosts and agents; 15 rules) and say "Showing N of M". The CSV exports on the list pages give more rows.
- **How it works:** `backend/api/src/report/` (`model.js`, `collect.js`, `render.js`, `pdf.js`), `routes/reports.js`, `frontend/public/reports.js` + `reportspage.js`. The API keeps no state between requests (it runs as replicas): the console asks for one section at a time, each is signed with a key derived from `JWT_SECRET`, and the PDF is drawn only from those signed parts, so preview and PDF match. The PDF request must stay under the 1 MB ingress limit; sections are capped for that.
- **PDF font:** the built-in Helvetica covers Windows-1252 only. Other characters (for example Devanagari) are written as `[U+XXXX]` and the report says so.
- Not included: vulnerabilities, file-integrity changes as their own section, scheduled or e-mailed reports, and saved report history.

## Dashboards
Overview · Security Events (alerts, search, investigations) · Threat Intelligence (IOC, freshness, allowlist/FP) · Integrity Monitoring · Vulnerabilities · Containers · Kubernetes · AI Analysis · Assets · Admin (enrollment, pipeline, audit). Every panel has an *i* popover with its metric, source, filters, drill-down, permission and freshness (generated into docs/dashboards.md). Filters live in the URL (shareable drill-downs), saved filters per user.

## Verification performed (2026-11-18/19, macOS, Docker Desktop, arm64)
- Compose stack built and started; all services healthy; UI/API/TLS ingest reachable.
- **End-to-end path run for real:** demo generator + real agents (Python 3.12 and **Python 2.7.18** containers) → HTTPS ingest → Kafka → processor (real Wazuh rules/decoders) → writer → ClickHouse → API → UI. 0 unexpected dead letters.
- `backend/tests/e2e.py` **102/102** (incl. a real `qwen2.5:0.5b` inference through containerised Ollama: grounded, audited, feedback stored) (auth/RBAC/CSRF, all endpoints, data correctness, drill-downs, injection attempts, analyst workflows, audit); `backend/tests/ingest_checks.py` **24/24 incl. Kafka-outage back-pressure + recovery**; 7 unit tests (redaction, schema compat, Wazuh engine, version matching, native rules, AI gateway grounding/safety with stubbed Ollama, agent TLS refusal).
- Docker collector run against the local Docker daemon (real container inventory/config risks, real exec detection). UI inspected in Chrome (Overview, Security Events, Vulnerabilities, Kubernetes).

## Limitations
**Not tested / not done:** AI quality with the recommended `qwen2.5:3b` (only the tiny `qwen2.5:0.5b` was run; its summaries were slow on CPU (~33 s) and of limited accuracy — the grounding/redaction safeguards, not model quality, are what is verified; host Ollama via `host.docker.internal` untested); live Kubernetes cluster and API-server audit webhook (synthetic payload only); Windows; CentOS 6/Ubuntu 12.04 hosts; multi-node/HA; load/performance testing; Python 2.7 hosts *without* TLS 1.2 (guard unit-tested only).
**By design/scope:** vulnerability coverage is stated per host type in docs/vulnerability-feed.md (CentOS is approximate via Red Hat; Windows and macOS cover the OS build/version only; pip/npm cover pip-installed and global npm packages only); single-node Kafka (RF=1) and ClickHouse; no TLS on internal hops/UI; dev identity provider (no SSO/MFA); FIM is polling with owner-only attribution; vulnerability and IOC feeds are demo fixtures (admin API for IOCs; CVE feed via SQL/file); Wazuh ruleset is a 4.14 subset with a Python evaluator (approximate frequency semantics, no CDB lists/FTS/JSON decoders); no active response/containment (by design); no SCA, rootcheck, cluster mode; no email/webhook notifications; duplicates can appear transiently in counts (at-least-once, merge-time dedup); counts via `count()` not `FINAL`.
**Wazuh repositories:** the Indexer/Dashboard/Filebeat repos were not changed; the Wazuh agent/manager C/C++ code was not modified — the stack bypasses them.
