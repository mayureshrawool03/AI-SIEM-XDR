# Incident investigation

One incident as a full page with nine sections: `#/incident?id=<incident id>&tab=<section>`. The incident, the section and every filter are in the address, so a link opens exactly that view and the browser's Back/Forward move between views. Old `#/incidents?open=<id>` links (Slack, reports, the list) redirect here. Everything except the AI section is computed from stored records by fixed rules, **without a model**.

| Section (`tab=`) | What it shows |
|---|---|
| Overview (default) | title, id, status, assignee, first/latest/duration; "What happened"; source, destination, direction, signature, firewall action, target asset (each shown as **Unavailable: why** when no record states it); severity, risk, detection confidence, firewall outcome and compromise assessment as five separate concepts; affected assets; evidence summary; the next analyst step; notification delivery; what is missing and what that changes |
| Evidence (`evidence`) | every linked alert and event, with refs, times, source-record links; an event that cannot be found is listed as missing |
| Timeline (`timeline`, `kind=`, `from=`, `to=`) | detections, events, analyst actions, notifications and AI runs on one UTC clock |
| Network activity (`network`) | flows built from the addresses and ports on the linked records, with the firewall action each states |
| Related alerts and detections (`detections`) | per detection: severity, risk points, name, matches, type (rule-based, signature-based, behavioral, statistical) with an explanation, threshold (only when the alert recorded one), first/last observed |
| Asset context (`assets`) | inventory, criticality, vulnerabilities, failed configuration checks, exposed services; unavailable values are labelled |
| AI assessment (`ai`) | the optional local-model analysis (see below) |
| Recommended actions (`actions`) | the analyst workflow, the conclusion, notes, the audit trail, rule-based guidance, linked response actions |
| Raw events (`events`, `offset=`) | the linked events, sanitised |

## Separate concepts

- **Attempt observed**: always true for an incident: detections exist. It never means an attack succeeded.
- **Firewall outcome**: `blocked`, `allowed`, `mixed` or `unknown`, only from an action a record states (drop/deny/block/reject ... or accept/allow/permit ...). No record means **unknown**, never blocked or allowed.
- **Compromise assessment**: an analyst's recorded conclusion, or *indicators present* (listed with their evidence: for example a successful sign-in after failures from the same address), or *not established*. Never derived from severity or confidence. It lists what cannot be concluded.
- **Severity**: how serious the detections are (the engine's reasons are shown).
- **Risk score**: 1 to 100, a prioritisation aid, **not a probability**. Shown component by component: highest alert level x 5, + 6 per extra rule (up to 4), + 5 per extra telemetry area (up to 3), + 10 for progression/spread. The page recomputes it from the stored alerts and checks it against the stored value; if it cannot reproduce it exactly (a sampled incident, another engine version) it says so and shows the stored value unchanged. Queue priority (analyst feedback, host criticality) is shown separately and orders the queue only.
- **Detection confidence**: how well independent evidence supports "something real was detected". Components shown the same way. Not a probability and not an outcome.

**Missing data never silently changes a score.** Unmapped assets, unmapped addresses, missing events, no firewall action, unset criticality, stale hosts: each is listed with its effect (none on severity, risk and confidence; host criticality affects queue priority only, and an unclassified host has no effect).

## Analyst workflow (every action is audited)

Acknowledge, investigate, assign, set a due date, escalate, resolve, dismiss (false positive / benign / duplicate / accepted risk, with a note), reopen, add a note, correct the assessment, and **record a conclusion**: suspicious, benign, **attack confirmed**, false positive, undetermined. A conclusion is a statement by a person: it is never made by the system or the AI, needs a note, and **"Confirm attack" needs a note of at least 15 characters and an explicit confirmation that it is the analyst's own conclusion**. Conclusions change no status by themselves. Every action is appended to `siem.incident_actions` (who, role, when, status before/after, note) together with a **snapshot of the evidence at that moment** (evidence hash, alert count, latest alert, severity, risk), so an old decision can be read against what the evidence looks like now. Nothing is edited or deleted, and the system's assessment is never overwritten. New actions: `acknowledge`, `conclude` (through the existing `POST /api/incidents/:id/actions`).

## AI assessment (optional, `qwen2.5:3b`)

An analyst asks for it (permission `ai`, with a confirmation that shows what is sent: only this incident's alert groups as numbered lines). The request is recorded in the audit trail and runs in the background; the page polls. It reuses the incident engine's evidence builder, prompt and validator (`incident_llm.py`, now `incident-analysis/2`, which adds **investigative questions** and **evidence gaps**). Results are shown **beside, never inside** the deterministic findings:

- statements are typed *observed* (must cite alerts of this incident) or *hypothesis*; each citation resolves to the stored alert, its time, host and linked event ids;
- the page checks the output again when it is read and **withholds**, with the reason, any statement that cites nothing of the incident, claims an attack outcome (succeeded, failed, blocked, compromised) or a response, names an address or host that is not part of the incident, or reads as an attack instruction; an ATT&CK stage that no rule of the incident maps to is shown as an unverified suggestion, never as a mapping;
- unavailable Ollama, a failed request, an invalid reply, an AI service that is down or too old each have their own message, and the rest of the page keeps working;
- it changes no severity, risk, status or notification, sends nothing and runs nothing.

AI service: `POST /v1/incident/analyze {incident_id}` (same token as the other gateway calls). An older ai image answers 404 and the page says to deploy the new image.

## Notifications

Delivered only when the provider confirmed it: `status = sent` **and** HTTP 200 **and** a recorded delivery time (`siem.slack_outbox`). Queued, in progress, failed (with attempts and next attempt), gave up, cancelled and "recorded as sent without confirmation" are shown as not delivered. The incident alert in the platform's own alert queue is a different thing and is shown in the policy text, not as a notification.

## Safety

Nothing on the page blocks traffic, isolates a host, notifies anyone or runs a command. A response action is a request on the Response Actions page with a written reason and a second person's approval. Raw events are sanitised for display (secrets and credentials replaced with `[REDACTED]`, control characters removed, long values cut); the stored records are unchanged. The page puts raw and model text in only as text.

## API

`GET /api/incident/:id/{overview|evidence|timeline|network|detections|assets|ai|actions|events}`, `POST /api/incident/:id/ai/analyze`; analyst actions through `POST /api/incidents/:id/actions`. Source: `backend/api/src/routes/investigation.js`, `backend/api/src/incident/*` (outcome, risk, model, ai), `frontend/public/investigation*.js`.

## Deploying

Rebuild the **api**, **ui** and **ai** images (the ai image gains `POST /v1/incident/analyze` and the `/2` prompt). No migration: it uses the existing incident tables (migration 009, 018, 019). Without migration 018 notifications show as unavailable, and everything else works.

## Tests and limits

`backend/api/test/investigation.test.cjs`, `backend/tests/test_incident_ai_request.py`, `frontend/test/investigation.test.cjs`. Verified against a real ClickHouse with an incident built by the real correlation engine (the recomputed risk 87 and confidence 85 matched the engine's stored values), the real API and console, and headless Chrome, with a **scripted Ollama**: not a real model. Limits: network activity is built from alert and event fields, not flow records; direction is inferred from address ranges unless a record states it; a firewall action is recognised only from common action words; incidents with more than 200 alerts store a sample of them (the page says so, and the risk components are then shown as not reproducible); the incident's own timeline holds the most important 80 detection groups.
