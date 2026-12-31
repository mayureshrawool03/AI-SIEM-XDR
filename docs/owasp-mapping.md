# OWASP Top 10:2025 mapping

Console: **Threat intelligence > OWASP Top 10** (`#/owasp`), any role with `read`. Read-only: it changes no data and runs no action. No database migration or new grant is needed.

It answers "which categories does our stored evidence relate to, and what can we not see?". It is **not** a compliance result, a security score or proof that anything is secure.

## Edition and configuration

**OWASP Top 10:2025 is the only edition.** It is built into the API's server-side catalog (`backend/api/src/owasp/catalog.json`), so a fresh install needs no setting. There is no `OWASP_VERSION` variable any more: a leftover one is ignored and can be deleted. The API accepts `?version=2025` (so old links keep working in the console, which drops the parameter) and answers 400 to any other value.

The catalog check (`validate()`, run by the tests) requires the ten official ids, names and category addresses. Names and the list were read from <https://top10.owasp.org/2025> on 2026-11-26, and each of the ten category addresses answered HTTP 200 that day.

## The five results

| Result | Meaning |
|---|---|
| Evidence found | At least one stored record is mapped to the category (false positives excluded from the count) |
| No matching evidence found | The sources were read, at least one kind of needed telemetry is current, and nothing matched. **Not** "secure": only part of any category is observable |
| Data is stale | Nothing matched, and the newest data of **every** received kind of telemetry for the category is older than its limit (`stale_hours` in the catalog), so recent activity may be missing |
| Not monitored | No mapping exists for the category, or none of its telemetry was received in the scope and time range |
| Data unavailable | A needed query failed or returned only part of the data, and no evidence was found. Evidence found with a failed source says there may be more |

Stale limits: logs and Kubernetes records 24 h, container runtime events 72 h, software inventory 48 h, listening ports 6 h, agent heartbeat 1 h. File integrity has **no** limit (it records only changes, so age says nothing). A quiet but healthy source, for example a web server with no traffic, also reads as stale. Findings from current-state sources are badged *stale* when their latest scan or snapshot is older than 48 h (vulnerabilities), 6 h (ports) or 24 h (agent log sources).

"Telemetry received" means at least one host (or collector) sent it in the time range. It does **not** mean every host does: the page shows the host count, and the host filter judges one host at a time.

## Findings and alert detail

A **finding** is one record group in one category: a rule on a host, a package on a host, a failed check on a host, and so on. Its id (`OWF-` and 20 hex digits) is derived from those keys and the category, not from the mapping text, so links and Slack history survive catalog edits.

The overview lists all findings (up to 500, open and most severe first) with filters. **A finding's page** (`#/owasp?range=30d&finding=OWF-…`) and the **alert drawer** of any mapped alert show: finding and alert IDs, severity and its basis, status, category, host, first and latest observed (with time zone), the detection and why it triggered (with the rule engine's recorded conditions when stored), supporting evidence and source values (for vulnerabilities: id, package, installed and fixed version, CVSS, known-exploited flag of the feed), known blast radius apart from potential impact, related alerts, incidents and source events, investigation and remediation guidance, references (the OWASP category page, web addresses stored by the feed or check, NVD for real CVE ids), what is missing, stale or unavailable, and Slack delivery results.

Not claimed: exploitability, reachability or attack success. A package is never linked to a listening port. Alert and event lists show the latest 25. The drawer shows combined detail for alerts from the last 29 days. Severity and status come from the stored records only. **No model is used** by this feature.

## Slack

Administration > **Slack notifications** > *OWASP Top 10:2025 alerts* (administrators). Choose severities and statuses (*new*, *investigating*, *escalated*, *resolved*). Defaults: off; critical and high; new and escalated. Requires the finding-notification setup (webhook secret on the `ai` service, migrations 018 and 025 with grants, `PUBLIC_BASE_URL` for the link). It works whether or not finding notifications are on, and shares their channel, queue, retry, hourly limit and cooldown.

* What already exists when you switch it on (or when a source is first read completely) is recorded, not posted.
* One message per finding. It is posted again only if its severity rises or it moves to another **selected** status; the same severity-and-status pair is never repeated. More events or newer times are not a change. False positives are never sent.
* *Resolved* is sent only while the resolved finding is still reported (alerts, incidents, vulnerabilities, UEBA). Configuration, port and agent findings simply disappear, so no resolve message exists for them.
* The API hands over small records; only the ones to be posted are expanded (at most 40 per pass, the rest on the next pass, every `NOTIFY_FINDINGS_INTERVAL_SEC`, default 120 s). The window is the last 7 days.
* A message states the status **when it was queued**; it is not cancelled if the finding changes while waiting.
* With both kinds of notification on, one problem can arrive twice: once as a host finding and once as an OWASP alert. Each kind removes its own duplicates only.
* Failures: the admin page shows a *Delivery problem* notice, each delivery's error and *Retry failed*; each finding page shows its own deliveries. Messages are redacted and escaped; only the console, OWASP category and NVD links are made clickable.

## What is mapped

The list is `backend/api/src/owasp/catalog.json`; each category page shows its own mappings with rationale and telemetry. In short:

| Evidence | 2025 | Type |
|---|---|---|
| SQL injection, XSS, Shellshock web rules | A05 | direct (an attempt, not a proven weakness) |
| Vulnerable packages (host and image inventory) | A03 | direct |
| Container and Kubernetes setting checks, privileged container start | A02 | direct |
| Anonymous cluster access (rule and permission check) | A01 | direct |
| Broad cluster permissions | A01 | inferred |
| Mutable image tags | A03 | inferred |
| Failed and repeated sign-ins, T1110, UEBA failed-login burst | A07 | inferred |
| Clear-text services listening | A04 | inferred |
| Other risky listening ports, world-writable files | A02 | inferred |
| Critical file changes, download-and-run in a container | A08 | inferred |
| Cleared event logs, audit policy change, silent or unreadable agents | A09 | inferred |
| Web server 5xx errors | A10 | inferred, low |
| An incident with a mapped member alert | as the member | always inferred |

**Not monitored by anything here:** A06 Insecure Design.

**Deliberately unmapped** (listed on the page with the reason): "common web attack" (mixed patterns), "web attack returned 200", error-volume and scanning rules, denied access, threat-feed matches, and other UEBA anomalies. Any detection without a mapping appears under *Unmapped evidence*. MITRE ATT&CK techniques are not translated to OWASP categories, except T1110 (brute force). Vulnerability records carry no CWE, so a CVE is never mapped to a weakness type such as injection.

**Direct** means the rule or check identifies that kind of weakness or attack. **Inferred** means the evidence suggests it and could mean something else. **Confidence** is a fixed judgement about the mapping, not a probability and not the severity.

**Priority** uses open evidence only: the highest severity of direct evidence, or of inferred evidence counted one level lower, whichever is higher.

## Links to remediation
A vulnerability evidence item links to the [guided remediation](guided-remediation.md) of its most severe open finding, and to all findings of the package.

## Status, time and blast radius

- Alerts: grouped per rule and host; status from triage. A group with any open or untriaged alert is open.
- Incidents: the incident's status; `dismissed` counts as false positive.
- Vulnerabilities, ports and agent health are the **latest stored state**, whatever the time range.
- Configuration checks report failures only, within the time range. There is no "passed" record, so an absent failure proves nothing.
- Blast radius covers a category's **open** evidence, using the same method as Recommendations: *known* is named in the evidence, *possible* is an estimate from observed links. It is worked out on a category page (for all its open evidence) and on a finding page (for that finding).

## Add or change a mapping

Do this whenever a detection rule, configuration check, UEBA detection or telemetry source is added, renamed or removed.

1. **Find evidence nobody mapped:** the *Unmapped evidence* table on the page.
2. **Decide.** Does the rule itself identify the weakness or attack class (`direct`), does it only suggest it (`inferred`), or can the record not tell (add to `unmapped` with the reason)? When in doubt, do not map.
3. **Edit `catalog.json`.** A mapping needs:

```json
{ "id": "web-sql-injection", "source": "alerts", "match": { "rule_ids": ["wazuh-31164"] },
  "category": "A05", "relation": "direct", "confidence": "high",
  "telemetry": ["web_logs"], "rationale": "What the record shows, and what it does not." }
```

| `source` | `match` may use |
|---|---|
| `alerts` | `rule_ids`, `groups`, `mitre` (any one matches) |
| `config` | `check_ids` |
| `ueba` | `detections` |
| `ports` | `ports` (only listeners the port reference calls risky, and not approved) |
| `vulnerabilities`, `agent_health` | `all: true` |

Prefer `rule_ids`: a group or technique also catches rules added later. When two mappings point to one category, the more specific wins (direct, then rule ID, then group). A rule ID listed under `unmapped` stays unmapped even if its group matches a broad mapping; a mapping naming the rule ID overrides that.

4. **New telemetry:** add it to `telemetry` in the catalog and teach `readTelemetry` in `owasp/collect.js` how to see whether it arrives (`T_EVENTS` for event-based sources). Without that check a category would be wrongly "not monitored".
5. **New evidence source:** add it to `SOURCES` and `SHAPE` in `collect.js`, and to `SOURCES`, `SOURCE_LABEL` and `MATCH_KEYS` in `model.js` and `SOURCE_LABEL` in `frontend/public/owasp.js`.
6. **Run the tests:** `node --test backend/api/test/owasp.test.cjs frontend/test/owasp.test.cjs` (and `python3 -m pytest -q backend/tests/test_owasp_notify.py`). One checks that every rule ID, group, check ID and detection in the catalog exists in this repository, so a renamed or mistyped rule fails instead of silently dropping evidence. It cannot judge whether a mapping is *right*, or notice a new rule nobody mapped. Add a representative case for a new mapping.
7. Deploy the **API** image (the catalog is part of it) and the console image if its files changed.

## Limits

- Wazuh-rule evidence exists only while those rules are enabled. Give the API the processor's `WAZUH_RULES_ENABLED` and `AI_ONLY_ACKNOWLEDGED` ([how](mitre-attack.md#wazuh-rules-switched-off)): with rules off, a category only they detect reads *Not monitored*; without the settings the page says the rules are not confirmed. Rules below `ALERT_MIN_LEVEL` raise no alert and are not counted.
- Each source reads at most 5,000 record groups (highest severity first for alerts, vulnerabilities and checks). Beyond that the source is "partly read". A category page lists at most 500 items.
- A configuration check or Kubernetes record that is not tied to an enrolled host is shown by cluster name and is left out when one host is selected.
- Results are cached for one minute per API replica.
- Telemetry presence for file integrity, software inventory and enrolled hosts looks at stored current state, not only the chosen time range.
