# Blast Radius: the investigation graph

`#/blast` (Explore > Blast Radius) and the *Blast radius* tab of an incident. One component (`frontend/public/blastpanel.js`), one builder (`backend/api/src/incident/blast.js`). Nothing is drawn that a stored record of the chosen incident (or of the chosen host, account or address) does not name.

## What can appear (and only this)

| Node | Comes from | Notes |
|---|---|---|
| Incident | the incident itself (centre of an incident view) | |
| Alert (detection) | `siem.incident_members` | one node per stored alert; names the host it was raised on |
| Host | the host an alert or event was raised on, matched to the inventory | `Alert raised here` means an alert was raised there, not that it was compromised. A host reached only by an address match is a **connected system (inferred)** |
| Account | the user name on an alert or event | a name is not proof of one identity |
| Process | process / network events the alerts cite | needs endpoint process telemetry |
| Network address, Service / port | addresses and ports on alerts and events | not network flow records |
| ATT&CK technique | `mitre_ids` carried by the alert record itself (the rule's own metadata) | **labels the detection; it is not evidence the technique was used.** Direct (observed) when a platform rule or the Wazuh rule metadata names it; inferred when a statistical/AI detector does. Never guessed from behaviour |

| Relationship | Basis | Direction |
|---|---|---|
| contains, raised on, alerted on, started by, run by, port | observed (a stored record states it) | yes, by the nature of the relationship |
| connection | observed | yes only when the record states it (solid arrowhead) or it is worked out from the host's own inventory address (**hollow** arrowhead, labelled) |
| account on host, process on host, address named in a record | observed | none: the records name both ends together |
| address listed in the inventory for a host | **inferred** (dashed amber) | none; the host is a connected system, never affected |
| alert maps to technique | rule mapping (dotted violet) | alert to technique |

Shared time, a shared subnet or mere connectivity never creates a node or a link. Not collected, so never drawn: machine identities, cloud/SaaS applications, other devices, secrets (see "Data coverage" on the page).

## The view

A dark canvas with a deterministic network layout (the same data always gives the same picture; *Layered* gives the earlier columns). Wheel or +/- zoom, drag the background to pan, drag a node to move it, **Fit**, **Reset**, double-click the background to fit. Type chips (top left) switch each entity type on or off and show the count the records name; `+N` is what the graph limit left out. Selecting a node or a line opens its identifiers, relationships, times, confidence statement and the source records (alerts and events, with links). **Expand from this entity** reads the stored alerts that name a host, account or address (`GET /api/blast/entity`) and adds what they name to the graph on screen; each expansion is listed and can be removed, and new nodes are marked. The summary keeps counting the original view only.

Limits are visible: the graph draws the 40 most-evidenced entities (every affected host always), shows "N not drawn", lists them, and *Show more* raises the limit to 300. Above 150 entities the picture says it is in compact mode. A stale incident (newest record over 24 h old) says so. Empty and partial data say what is missing and what telemetry would show more.

Accessibility: every node is a focusable button with a spoken label (Tab, Enter, arrow keys between nodes, Escape, +/-/0 on the canvas); the same relationships are in the detail panel and in a table; shape, icon and line style carry meaning, never colour alone; reduced motion is respected; below 760 px the controls stack above the graph.

**Not provided: a 3D view.** It would need WebGL, which cannot be made keyboard-accessible or reliably readable here; the 2D graph and the table are the supported views.

## Authorization and audit
`GET /incident/:id/blast`, `/blast/entity` and `/blast/shared` need only the `read` permission, like the other investigation views, and are audited. There is no tenant concept in the repository, so there is no tenant boundary beyond roles. Values are shown as text; secrets are redacted on ingest.

## Verified and not
Unit tests (`backend/api/test/blast.test.cjs`, `investigation.test.cjs`, `frontend/test/blast.test.cjs`, `blastgraph.test.cjs`) and a real-browser preview with fixture records through the real builder: selection, keyboard, chips, edge details, expansion, layouts, a 300-entity graph, empty state, narrow screen. **Not run** against a live ClickHouse or real incidents; ATT&CK names need the mitre map (`/srv/ruleset/mitre_map.json`), otherwise only the id is shown.
