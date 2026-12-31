# Incident enrichment and the incident Slack message

An incident alert used to print "Unknown" or "Not available" for facts the platform already holds. `backend/services/ai/incident_enrich.py` now finds them, labels where they came from, and `slack_format.render` prints them. Nothing is guessed: a value that cannot be resolved safely stays unset and says what would provide it.

## Where each fact comes from

| Fact | Source | Rule |
|---|---|---|
| Host identity, addresses, OS | `siem.assets` | Stable asset id first. Host name or destination address is used only when exactly one host matches; two candidates are "Ambiguous" and nothing is chosen. The match basis and the inventory age are shown; older than 48 h is flagged stale. |
| Environment, criticality, owner | `siem.asset_attributes` | As an administrator set them, with who set them and how long ago. Not set: "Not set in the asset inventory" plus where to set it. |
| Source / destination, port, protocol, direction, process, firewall action | Linked events (`siem.events`), else the alert record | Event-level: one line per linked event, never merged. An event cited by two alerts appears once. Direction is the recorded one, else inferred from address ranges and labelled inferred. A firewall outcome comes only from a recorded action word (drop/accept...), never from severity. |
| Related hosts | A record inside the incident whose source address belongs to exactly one other inventoried host | Listed as verified. Current socket-snapshot rows are listed separately as "current observation, not proof it was involved". |
| Threat intelligence | `siem.ioc_matches`, `siem.ioc_feed`, `siem.ioc_feed_status` | A lookup is claimed only when one happened: a recorded match (feed, confidence, time), or "no match" when feeds were loaded before the address was first seen (flagged stale if the feeds are over 7 days old). Otherwise the specific reason: no address, internal address, lookup not configured, unavailable. The platform has **no external reputation provider**; the message says so. |
| Timeline, counts, rules, evidence | `siem.incident_members` | Counts come from the incident totals; evidence is deduplicated per rule with its count. |

Severity, calculated risk, detection confidence, the firewall outcome and the compromise assessment ("not established") are printed as separate values. ATT&CK ids are rule metadata and link to attack.mitre.org only when well-formed. AI hypotheses are labelled; no response action is taken.

## States used instead of "Unknown"
Not recorded in the source event · Not recorded in the source alert (no event is linked to it) · Host not found in inventory · Ambiguous · Not collected by this integration · Lookup not configured · Unavailable or stale · Not applicable · Not set in the asset inventory.

## Message layout
Summary and the separate measures, affected host, network activity, threat intelligence, timeline, key evidence, verified related assets, investigation steps (with official references), data gaps, then a button to the full incident page (`#/incident?id=`). If enrichment fails, the message still goes out and says enrichment could not run.

## Limits
Sources the platform does not collect stay gaps: firewall/IDS action, ports and protocol (sign-in logs carry none), process names without the process collector, external reputation. Events outside retention are reported as not retrievable. Documentation address ranges (203.0.113.0/24 and similar) count as public, not internal. The console incident page was not changed; this covers the backend enrichment and Slack delivery. Tests: `backend/tests/test_incident_enrich.py`.
