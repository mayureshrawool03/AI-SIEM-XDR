# Potential exposure if compromised

The Blast Radius page (`#/blast`) and the incident's **Blast radius** tab show what a selected host could expose **if it were taken over**, from evidence the platform has observed. It is an exposure analysis. It does not say the host is compromised; compromise evidence (alerts, analyst conclusion) is a separate panel.

## What loads, and why it no longer hangs
The old tab built the whole incident bundle (about six sequential queries, each allowed 20–25 s) before drawing anything, and the browser request had no time limit. Now:
- `GET /api/exposure/incident?incident=ID` is small (incident + affected hosts).
- `GET /api/exposure/host?asset=ID[&incident=ID&range=24h|7d&limit=&offset=]` reads every source **in parallel**, each with its own limit (`EXPOSURE_SOURCE_TIMEOUT_MS`, default 9000). A failed or slow source is reported in `sources[]` and the rest is still returned (`partial: true`). Only a failure to read the host record itself returns 502.
- The browser uses `apiBounded()` (30 s limit, cancelled when you navigate away). It always ends in: result, empty, partial, or an error with **Try again**. A Cancel button is shown while loading.
- Permission: `read`. Ids are validated; database error text is never returned.

## What is calculated (observed only)
- Peers: connection snapshots grouped per (direction, protocol, peer, service port); many snapshots or ephemeral ports are one item with the counts. Direction is *derived* from the host's own listener table unless an endpoint event states it, and says which.
- A peer is named as a managed host only by an inventory address match, labelled *inferred*; an address listed for several hosts is not given to any.
- Listeners with bind kind (loopback / one interface / all interfaces), owner process and policy. A wildcard bind is never described as internet reachable.
- Accounts running processes (process inventory only; no credential is collected).
- Freshness (current ≤ 6 h, recent ≤ 48 h, old) and observation confidence (by snapshot count). Order is by number of evidenced reasons, not a risk score.
- Second hop: only on request, from that peer's own records, marked indirect.

## Not collected (stated in the page, never guessed)
Authorization/trust (who can authenticate where), service dependencies, credential/secret exposure, firewall and routing rules, per-flow records with byte counts.

## Files
`backend/api/src/exposure/model.js`, `routes/exposure.js`, `ch.js` (per-query limits); `frontend/public/exposure.js`, `exposurepanel.js`, `bounded.js`, `lib.js` (`apiBounded`). Tests: `backend/api/test/exposure.test.cjs`, `frontend/test/exposure.test.cjs`.
