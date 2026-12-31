# Integrity Monitoring

File metadata and SHA-256 only; file contents are never collected. KAVACH never reverts a file.

## Monitoring status (first tab)
| State | When |
|---|---|
| Scans reporting | A scan reported within 3 scan intervals (at least 15 minutes), complete. It does **not** mean files are intact |
| Scan incomplete | File limit reached, unreadable folders or paths, files without a content hash, or **none** of the monitored paths exists |
| Check is stale | The last reported scan is too old |
| Agent not reporting | No heartbeat for 15 minutes |
| Monitoring disabled | The heartbeat lists no `fim` collector |
| Scan status not reported | Agent older than **1.4.0**, or no scan finished. The last check time is unknown |
| Status unavailable | `siem.agent_status` (migration 022) cannot be read |

A single monitored path that does not exist is shown as a note, not as a gap (default paths such as `/usr/local/sbin` are not on every host). Files removed from it are still reported as deleted, and files appearing there later as created.

"Last reported scan", monitored paths and problems come from agent **1.4.0+** (heartbeat field `fim`, kept in `agent_status.stats`; needs the new **processor** image). No migration.

**Agent 1.4.0 also fixes false "deleted" events.** Older agents reported files as deleted when the file limit was reached, when a folder became unreadable, or when a path was newly excluded. A deletion is now reported only when the system says the file is gone. Deletion records already stored by older agents are not corrected: treat them with care.

## A change
Observed values, the first baseline record for the path, and the result: *matches*, *differs* (content, size, permissions or owner), *cannot compare content* (a hash is missing) or *no baseline record* (for example a later file, or aged out of retention). A matching baseline is not proof the file is good. Related alerts are those raised from the change record; incidents are those containing them. Guidance is general and advisory. Who changed a file is usually not recorded (only the owner).

The *Baseline status* tab shows the last reported state per path. A permission or owner change now counts as differing (it was shown as "in baseline").

## Review: approved, unexplained, not reviewed
The platform has **no source of change approvals**. Every change is *not reviewed (unknown)* until a person with `triage` records **approved** (with a note, such as a change ticket) or **unexplained** (with what was checked), after confirming. It changes no file, alert or baseline. Stored append-only in `siem.recommendation_actions` (migration 024, ids `fim:<event id>`); audit action `fim.review`. Without that table, reviews cannot be saved and the page says so.

Configuration integrity: Docker and Kubernetes checks have no stored baseline; they are linked from this page and handled in Configuration Assessment.

The optional AI explanation follows the rules in [guided-remediation.md](guided-remediation.md) (audit action `integrity.ai`). It cannot know what changed inside a file.
