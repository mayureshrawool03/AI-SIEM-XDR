# Threat intelligence (indicators of compromise)

Indicators (IP addresses, domains, file hashes) come from **uploaded lists** and from **automatic feeds** that the `feeds-worker` service downloads over HTTPS on a schedule. The processor checks incoming events against them. **A match is an investigation lead, not proof of compromise**: an indicator can be stale, shared infrastructure or a false positive, so look at the evidence and the asset before acting.

Page: *Threat Intelligence* (sidebar, Threat intelligence group). API: `backend/api/src/routes/intel.js`. Worker: `backend/services/feeds/iocsync.py` (+ `iocfetch.py`, `iocfeed.py`). Matching: `IOCStore` and `ioc_scan` in `backend/services/processor/main.py`.

## What is matched, and what is not

| Indicator type | Matched against | Notes |
|---|---|---|
| IPv4 address | source / destination address of events, remote address of network connections, IPv4 addresses found in log text | IPv6 is **not** matched; loopback, link-local, multicast and reserved addresses are refused as indicators |
| Domain | domain names found in log text and command lines, including sub-domains (`login.evil.example.com` matches `evil.example.com`) | DNS-server logs and proxy logs are **not** parsed as such; only text that reaches the events is searched |
| File hash (MD5 32 hex, SHA-256 64 hex) | SHA-256 of files seen by integrity monitoring, hashes found in log text and command lines | SHA-1 is **not** matched |
| URL, e-mail, registry key | not supported | refused with a reason, never silently dropped |

Event sources checked: log messages, file-integrity changes (new SHA-256), network connections (remote address), process events (command line, hash, remote address), container-runtime commands and the source address of Kubernetes audit events.

**Live matching does not look back; a look-back for NEW indicators does.** The processor matches events as they arrive and reloads indicators about once a minute, so a new or removed indicator takes effect within about a minute. When it notices indicators it did not have on the previous load (a feed sync added them, an upload, an indicator added again), it also searches what is **already stored** for the last `TI_RESCAN_HOURS` (default 24, at most 168) for exactly those indicators and records the matches (`field` starts with `history:`). Events older than the window, and indicators that were already loaded, are never re-checked, so *zero matches is not proof that an asset is clean*.

The look-back (`backend/services/processor/ioc_rescan.py`):

* searches **events** (addresses, message text), **network connections** (remote address), **file-integrity events** (new SHA-256) and **process snapshots** (command line). It decides with the same matcher as live matching, so both agree on what a match is; an allowlisted indicator never matches; a match found live and again by a look-back is one row;
* records matches only: **no alert and no notification** is raised for historical matches, so loading a feed cannot flood the alert queue;
* does nothing at start-up (after a restart every indicator would look new). Indicators loaded while the processor was down are therefore not looked back for;
* is bounded: a batch of more than `TI_RESCAN_MAX_INDICATORS` (default 20,000) new indicators is skipped and logged, never partly searched (live matching still covers every new event); at most `TI_RESCAN_MAX_ROWS` (default 50,000) rows per query (a query that hits it is logged as truncated: the oldest rows of the window are not searched); a database time limit per query (`TI_RESCAN_TIMEOUT_S`, default 60); needles are sent in chunks (`TI_RESCAN_CHUNK`, default 1,000). It runs in its own thread, so event processing never waits for it;
* only READS: the processor's database user needs `SELECT` on `events`, `connections`, `fim_events` and `processes` (`db/clickhouse/grants/ioc_rescan.grant.sql`; the `migrate` service grants it). Without it the processor log says so once and the look-back switches itself off; live matching is unaffected. The feeds worker has no access to events;
* is switched off with `TI_RESCAN=false`. The summary is one processor log line per pass: `ioc rescan: N new indicator(s), last 24h: M match(es) recorded`.

A connection or process row has no host name of its own: the newest name the events have for that asset is used.

Allowlisted indicators (by type and value) do not match. Expired indicators and indicators of removed feeds are not loaded.

Each match records: indicator, type, source feed, confidence, tags, affected asset, the event it came from, the field that matched, evidence (redacted, 300 characters), severity and timestamps; and raises an alert (`sx-ioc-100`). Severity follows confidence: 80 and above = 12, 50 to 79 = 10, below 50 = 7.

## Feeds

### Add a feed

*Threat Intelligence > Add automatic feed* (administrators). Or upload indicators once with *Upload indicators* (a list, plain text or csv).

| Setting | Meaning |
|---|---|
| Feed name | 1 to 60 letters, digits, dot, dash, underscore; starts with a letter or digit. Names the feed in matches and filters. |
| Address | `https://` only, a public host name (no IP addresses, no user name or password, ports 443 and 8443 only, at most 2000 characters). A query string is allowed but warned about: move a token to a secret instead. |
| Format | `text` (one indicator per line, `#` comments, optional second column = confidence), `csv` (optional header: type, value, confidence, tags, description, expires), `json` (a list, or `{"indicators": [...]}`). |
| Indicators are | Detect from each line, or force one type (IP only, domain only, hash only) for a plain list. |
| Refresh | Every 5 minutes, hourly, 6 h, 12 h, daily, 2 days, weekly, 30 days. See *Schedule*. |
| Default confidence | 0 to 100, used when a row has none. |
| Expire after (days) | 0 = never. Otherwise every successful sync renews the indicators for this many days, so they expire if the feed stops being reachable. |
| Tags | Added to every indicator (up to 10). |
| Replace mode | Indicators the feed no longer lists are withdrawn. A download that would withdraw more than half of a feed (once it holds 20 or more) is refused as truncated. |
| Credential | Optional. The **name** of a key (`TI_FEED_...`) and the header it is sent in. The value is never typed into the console, stored in the database, logged or returned. |

Example, Feodo Tracker (public, no credential): address `https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt`, format text, IP addresses only, refresh every 5 minutes, replace mode on.

### Feeds that are set up for you

Migration `040_default_threat_feeds.sql` adds two public feeds when the database is migrated, so there is something to match against before anyone configures anything:

| Feed | Source | Refresh | Confidence |
|---|---|---|---|
| `Feodo-Tracker-recommended-IPs` | abuse.ch Feodo Tracker, botnet C2 addresses | every 5 minutes | 90 |
| `ET-compromised-IPs` | Proofpoint Emerging Threats, compromised hosts | every 6 hours | 50 |

Both are plain-text IPv4 lists in replace mode with no credential, and both addresses were fetched and checked when the migration was written (an abuse.ch SSLBL list was left out: it was empty). The migration runs once and only adds a feed when **no row of that name exists, removed or not**, so it never overwrites settings you changed and never brings back a feed you stopped or removed. These feeds are downloaded **by default**: if the environment may not reach the internet, stop them (*Stop automatic sync*) or set `TI_FEEDS_ENABLED=false`; an unreachable feed only shows as failed and retries with a growing delay. Each addition is in the audit log (user `system`). Rollback: `db/clickhouse/rollback/040_default_threat_feeds.down.sql`.

### Credentials

Put the value in the Kubernetes secret `siem-ti-feeds` (compose: a line under `feeds-worker`) under the key you name, then restart `feeds-worker`:

```sh
kubectl -n kavach create secret generic siem-ti-feeds --from-literal=TI_FEED_ABUSECH='<key>'
kubectl -n kavach rollout restart deploy/feeds-worker
```

The key must match `TI_FEED_[A-Z0-9_]+`; the header is one of Authorization, X-API-Key, Auth-Key, X-OTX-API-KEY, API-Key. A credential is only sent to the configured host, never to a host a redirect leads to. Without the secret the sync fails with a message naming the missing key.

### Edit, disable, sync, remove

* **Edit**: change any setting; a blank address keeps the stored one.
* **Disable / Enable**: a disabled feed is not downloaded; indicators already loaded keep matching.
* **Sync now**: queues a request; the worker runs it on its next pass (within a minute). Refused while a sync is running or already queued.
* **Stop automatic sync**: the feed's settings are removed; the indicators stay until *Remove indicators*.
* **Remove indicators**: withdraws the feed's indicators (matches already recorded stay). Refused while the feed still syncs automatically. A feed that is added again under the same name is downloaded in full.

### Schedule

The worker passes about every 60 seconds (`FEEDS_TICK_S`) in its own thread, so a long vulnerability import never delays a threat feed. A feed is due:

* never synced: at once; a *Sync now* request newer than the last attempt: at once;
* last attempt failed: after an exponential backoff (5 minutes, doubling, up to 6 hours);
* otherwise: **its interval after the last sync finished**. A feed refreshed hourly or less often is spread by a stable jitter (±20 %); a sub-hour feed is not.

A 5-minute interval is the shortest the worker accepts (stored as `interval_min`, migration 039, whole minutes from 5 to 59). The real period is the interval plus the time a sync takes (about a second for a small list). `TI_JOB_TIMEOUT_S` (default 300) caps one download.

**No overlapping syncs.** One worker syncs at a time (database lease `ioc-sync`); a feed with a `running` history row newer than the lease lifetime (`TI_LOCK_TTL_S`, 900 s) is skipped; the next run is timed from the *end* of the previous sync; a second worker instance waits.

### What a sync may change

Nothing is written until the download succeeded, parsed, and enough of it was valid:

* a failed download (network, HTTP error, refused credential, size or redirect limit): nothing changes, the previous indicators stay, a retry follows;
* more than half of the rows invalid (`TI_MAX_REJECT_RATIO`): refused as a probable format change;
* no valid indicators: failed, nothing withdrawn (an empty list never wipes a feed);
* a truncated replace-mode download: refused;
* identical content or HTTP 304 (the worker sends the stored validators only while the feed holds indicators): recorded as `not_modified`, nothing written. A feed with an expiry is rewritten every time, so its indicators are renewed.

Indicators are keyed by type, value and feed, so a repeated or interrupted sync is harmless; duplicates inside a download are merged (highest confidence wins).

### Status shown per feed

Last attempt, last success, next run, status (`running`, `ok`, `partial`, `not_modified`, `failed`, `waiting for first sync`, `disabled`), indicator count by type, version and the last error. The page warns when: no feed is loaded; a feed has no indicators (including when every indicator has expired); a feed is stale (no success for two cycles, at least 7 days); a sync failed (and whether it is being retried); a sync is running; or the `feeds-worker` is not reporting.

## Safe fetching

The console never downloads anything. The worker: HTTPS only; refuses non-standard ports, IP-literal hosts, internal and metadata host names (`localhost`, `.local`, `.internal`, `.svc`, `metadata.google.internal`, single-label names); resolves the host and refuses it if **any** answer is non-public (loopback, private, link-local including `169.254.169.254`, CGNAT, multicast, documentation ranges), connecting only to the vetted address; follows at most 3 redirects and checks every hop the same way; stops at `TI_MAX_MB` (default 64 MB; declared and streamed size); has a job timeout; ignores proxy environment variables. Errors never contain a credential.

## Access control and audit

| Action | Permission |
|---|---|
| View the dashboard, feeds, matches, evidence, allowlist | `read` (every role) |
| Allowlist an indicator, edit or remove an allowlist entry | `allowlist` (analyst and above) |
| Upload indicators; add, edit, enable, disable, sync, remove feeds | `admin` |

Audited (`siem.audit_log`): `ioc.feed.import`, `ioc.feed.remove`, `ioc.source.create|update|enable|disable|remove|sync_requested`, `ioc.allowlist.add|update|remove`, and every automatic sync (`ioc.feed.sync`, by `feeds-worker`, with its outcome).

## Deployment

1. Migrations `015_threat_intel.sql`, `016_ioc_feed_automation.sql`, `039_ioc_feed_interval_minutes.sql`, `040_default_threat_feeds.sql` (the `migrate` service applies them; the worker waits for them and says so). On an external ClickHouse also run `db/clickhouse/grants/threat_intel.grant.sql`, `threat_intel_auto.grant.sql` and `ioc_rescan.grant.sql`. Rollbacks: `db/clickhouse/rollback/`.
2. Deploy `api`, the UI, `feeds-worker` and the **processor** (the look-back is in `services/processor`; both use the backend image) (`k8s/kavach/11-feeds-worker.yaml`; the worker image carries `services/feeds`). Rebuild the image after a code change; the build clones the repository, so push first and change the `CACHEBUST` build argument.
3. Optional credentials: secret `siem-ti-feeds`.

Settings (worker): `TI_FEEDS_ENABLED`, `TI_JOB_TIMEOUT_S`, `TI_MAX_MB`, `TI_RETRY_BASE_S`, `TI_RETRY_MAX_S`, `TI_LOCK_TTL_S`, `TI_MAX_REJECT_RATIO`, `TI_MAX_WITHDRAW_RATIO`, `TI_MIN_WITHDRAW_GUARD`, plus `FEEDS_TICK_S`, `FEEDS_JITTER`. Settings (processor look-back): `TI_RESCAN`, `TI_RESCAN_HOURS`, `TI_RESCAN_MAX_INDICATORS`, `TI_RESCAN_MAX_ROWS`, `TI_RESCAN_CHUNK`, `TI_RESCAN_TIMEOUT_S`.

Manual troubleshooting, in the worker pod (use the worker's interpreter, not `/usr/bin/python3`; naming a feed forces a full download once):

```sh
cd /srv/feeds && /usr/local/bin/python3.12 iocsync.py [feed ...]
```

## Limits

Per feed 100,000 indicators; per upload request 5,000; at most 50 automatic feeds; value 300 characters; description 300; 10 tags of 30 characters; expiry at most 1825 days.

## Tests

`backend/tests/test_threat_intel.py` (parsing, fetch protections, failed and suspicious downloads, replace mode, expiry, matching), `backend/tests/test_iocsync_interval.py` (schedule, overlap, 5-minute interval), `backend/tests/test_ioc_rescan.py` (new-indicator detection, the look-back, its limits, grants, default feeds), `backend/api/test/threat_intel.test.cjs` (addresses, settings, access control), `backend/api/test/ti_interval.test.cjs`, `frontend/test/ti_interval.test.cjs`. They use in-memory stand-ins. Migrations 001-040 (including 039 and 040, run twice, with an edited and a removed feed) and the look-back's SQL were run once against a local ClickHouse 26.9 with planted events (matches, an out-of-window event, an allowlisted address, a near-miss, repeated snapshots) when they were written; that script is not part of the suite. Nothing was run against a live cluster or from the running processor.
