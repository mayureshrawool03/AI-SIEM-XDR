# Server Configuration Risk

Console: **Endpoint security > Server Configuration Risk** (`#/config-risk`). API: `backend/api/src/routes/cfgrisk.js`; scoring: `backend/api/src/cfgrisk/model.js` (pure, no database); readers: `cfgrisk/collect.js`.

It is a **configuration risk assessment** built from evidence the platform already stores. It is not proof that a host can be exploited or has been compromised. Nothing here changes any system, and **no AI model sets or alters a score**.

## Evidence used (reused from existing features, nothing new is collected)

| Area | Evidence | Kind of finding |
|---|---|---|
| Weak authentication, insecure permissions, firewall, OS hardening, SMB1 | Configuration scan (agent 1.5.0+): Linux 8 checks (sysctl, sshd empty passwords / root login, `/etc/shadow` mode), Windows 6 (SMB1, RDP NLA, UAC, three firewall profiles) | Confirmed misconfiguration |
| Exposed services and ports | Latest listener snapshot (24 h) + the port policy; only a listener bound beyond loopback rated *risky* (high) or *sensitive* (medium) | Policy deviation (reachability through firewalls is unknown) |
| Missing security updates | Software inventory matched to the vulnerability feed, one finding per host and package (all CVEs of a package are one issue) | Vulnerability finding |
| Encryption, logging | Agent heartbeat: agent without TLS (spool-only); no collector enabled | Confirmed misconfiguration (a monitoring gap) |
| Anything stale, not evaluated, unsupported or silent | - | **Check that could not run** (adds 0) |

**Not collected, so not assessed** (listed on the page): password policy / lockout / MFA, disk encryption, TLS configuration of services, Linux host firewall state, pending OS updates, permissions of any file other than `/etc/shadow`, audit/logging daemon configuration, macOS configuration. Adding any of these needs new agent collection first.

## Score (method version 1.0)

`host score = min(100, round(sum of finding points) x criticality factor)` and `finding points = severity points x confidence factor x exploitability factor`.

* Severity points: critical 40, high 25, medium 12, low 5.
* Confidence: confirmed misconfiguration 1.0; policy deviation 0.6; vulnerability 0.8.
* Exploitability: public exploit recorded as known x1.3; a process named like the package is listening x1.15; otherwise x1.0.
* Criticality (only when an administrator set it; never assumed): low 0.8, normal 1.0, high 1.15, critical 1.3.
* Levels: critical from 70, high from 40, medium from 15, low from 1, none 0.
* Only findings on **fresh** evidence count (configuration scan 48 h, software inventory 48 h, ports 24 h, agent heartbeat 1 h). Stale, not-evaluated, unsupported or silent evidence adds 0, appears under "checks that could not run", and lowers **coverage**.
* **Coverage** is separate: the share of applicable sources (configuration scan, ports, software inventory, agent) that were current. Below 100% the score is a lower bound. A host with no current source is **not scored** ("Not scored" is not a clean result), and a score of 0 is "nothing failing in what was checked", not "secure".
* One underlying issue counts once (`issue_key`); the others are named in `also_reported_by`.
* Identical stored evidence gives identical scores and ids (tested, including input order).

## Per finding

Affected host, observed and expected values, evidence source, last checked, severity, kind, exploitability context, confidence and its limitations, the exact points it adds, rule-based remediation (why, fix, preconditions/rollback, service impact, verification), and **official documentation**. Documentation links come only from `backend/api/src/configcheck/sources.json` (each address and quoted wording was verified on 2026-11-26 when added); each entry says why it applies to the host's OS. A finding with no registered source says so; no URL is ever generated. Port findings cite a page only for 22 (OpenSSH, Linux hosts), 3389 (Remote Desktop, Windows), 445/139 (SMB, Windows) and 2375/2376 (Docker Engine).

The **AI draft** (permission `ai`, same gateway, audit trail, grounding checks and privacy controls as the other AI panels) receives only the finding's numbered evidence lines (secret-looking values masked) and documentation *metadata*, plus the limitations as "not known". It is labelled AI-generated, cites evidence refs, and states uncertainty. A failure (service down, disabled, rejected) shows a plain error and changes nothing. It never runs a fix; any future response action needs the existing four-eyes approval.

## Slack alert with the AI suggestion

Administration > Slack notifications > **AI suggestions for Server Configuration Risk** (off by default). When on, the API finds open, confirmed Server Configuration Risk findings at or above the chosen severity (default **high**; choose *low* to include findings such as ICMP-redirect settings), makes sure the local model has produced a suggestion for each (the same job, dedupe and limits as the finding page, at most 3 new model jobs per check, highest score first), and hands the finished ones to the AI service, which posts **one message per finding and evidence version** to the existing channel through the existing outbox (rate limit `max_per_hour` shared with the other streams, retries, delivery log).

The message shows the finding's own verified values, then the suggestion labelled **AI-generated and unverified** with its cited evidence lines, missing context and uncertainty, then only documentation the product registered, and a link back. A changed evidence version posts a new message that says it replaces the earlier one. Demo data is never sent; checks that could not run, stale evidence and unreadable sources never produce a message. Nothing is applied to any host.

Needs: Slack configured in the AI service (webhook), migrations 018 and 025 (already needed for the other Slack streams), the **api, ai and ui** images, and a ready model (see docs/ai-guidance.md). Enabling it on an estate with many findings produces a backlog that arrives gradually, because a CPU model needs minutes per suggestion.

## Authorization and isolation

Every route requires a signed-in user (`read`); the AI draft needs `ai` (not granted to viewers). **The repository has no tenant concept**, so there is no tenant boundary beyond roles; if tenants are added, `cfgrisk/collect.js` is the one place to scope the queries. Responses carry safe metadata only.

## Limits

* Scores are recomputed from stored evidence on each request; **score history is not persisted** and score changes are not audited (only AI requests are). A history table would need a migration.
* The vulnerability exposure check is a process-name match and cannot see firewalls.
* Only server-scope configuration checks are included (Docker/Kubernetes stay in Configuration Assessment).
* Verified with fixtures through the real scoring code and a browser preview; **not run against a live ClickHouse** or real hosts. The collector's SQL reuses existing queries but has not been executed here.

Tests: `backend/api/test/cfgrisk.test.cjs`, `backend/api/test/aisuggest.test.cjs` (Slack hand-over), `backend/tests/test_cfgrisk_ai_notify.py` (message and queueing), `frontend/test/cfgrisk.test.cjs`.
