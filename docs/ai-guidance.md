# AI-generated suggestions panel (automatic, persisted, bounded)

Shown under findings on Guided remediation, Configuration Assessment, Integrity Monitoring and Server Configuration Risk. Code: `backend/api/src/guidance.js` (server), `frontend/public/guidancepanel.js` + `guidance.js` (browser). Suggestions are text from the **local** model. They are labelled AI-generated and unverified, and never change a finding, severity, status, risk score or host.

## How it works now
1. When the page opens, the panel checks the model (`GET /api/ai/model-check`: Ollama reachable and the configured model installed).
2. If the model is **ready**, the role may use AI, and the **server's plan** says a request is needed, the panel asks by itself (`POST .../ai {auto:true}`). No button is needed. The button only appears as *Try again* / *Generate again* / *Cancel*.
3. The server decides (`plan`): **reuse** a result for the same evidence version younger than the TTL; **wait** if a job is already running; **back off** after a failure; otherwise **start**. A page load can therefore never start a second job. Two simultaneous requests are collapsed (reserved before the first await; replicas stand down for the oldest live request).
4. Every state is stored: `ai_requested` (queued) -> `ai_started` / `ai_attempt` (generating, one heartbeat per attempt) -> `ai_analysis` (done) or `ai_failed` (kind, attempt). Leaving, refreshing or reopening the page shows the same state; a running job is polled every 3 s and the panel refreshes itself when it finishes (also immediately when the tab becomes visible again). Polling stops after 20 minutes with a clear message.
5. Without the history table (migration 024 not applied or no grant) the same states are kept **in memory** (per API process) and the panel says results are not stored. Previously a long job ran inside one HTTP request that a proxy cut, so nothing was ever shown.

## Policy
| | default | env |
|---|---|---|
| Reuse a result for the same evidence version | 168 h | `AI_GUIDANCE_TTL_H` |
| Hard limit of one model request | 300 s | `AI_GUIDANCE_ATTEMPT_S` (the gateway's own `AI_TIMEOUT_S` is 240 s) |
| Attempts for transient errors (unreachable, request failed, rate limit, unknown) | 3, backoff 5 s then 20 s (Retry-After honoured, max 60 s) | code |
| Attempts after a timeout | 2 | code |
| Page-started retry after a failed job | not for 10 min, never after 3 in a row; a permanent failure (AI off, model missing, token refused, old service) is not retried by the page | code |
| A job with no event for one attempt + 90 s is "lost" (API restarted) | about 6.5 min | derived |
| Parallel jobs per API process | 2 | code |

The **evidence version** is a hash of the evidence lines except times that change on every scan, so a routine re-scan does not invalidate a result but a changed observed value does (then the old result stays visible, marked out of date, while a new one is requested).

## States the panel shows
Checking, Not requested, **Queued**, **Generating** (started N ago, attempt n of 3, Cancel), **Completed**, **Model unavailable**, **Timed out**, **Rate limited**, **Invalid response**, **Cancelled**, **Failed**. Each failure states what happened and what is allowed next. A malformed reply (bad shape, nothing passing the evidence checks) is shown as *Invalid response*, is not retried in a loop, and can be retried by a person.

## Documentation check: which suggested actions are documentation-supported

Every actionable step of a suggestion is checked, by fixed rules and **not by the model**, against official documentation this product retrieved. The result is computed when the page is viewed (`backend/api/src/verify/docverify.js`), so the source-check time is the real one and a page that changed later changes the verdict. Nothing is stored and no finding, severity, status, score or host is touched.

**Source types that count as official:** only hosts on the retrieval allow-list (`configcheck/retrieve.js`), each the vendor's or project's own documentation: Docker, the Kubernetes project, the Linux kernel documentation, the OpenBSD project (OpenSSH manual pages), the Linux man-pages project, Microsoft Learn, and the distribution/vendor security pages (Ubuntu, Debian, Red Hat, Alpine, AlmaLinux, SUSE, nginx, Apache, OpenSSL, OWASP). Each address a finding may cite is registered in `configcheck/sources.json`. No blog, forum, search result or AI-written page is a source, and the model is never asked for, or allowed to introduce, a URL.

**How a source is obtained.** The existing mechanism: off unless `GUIDANCE_SOURCE_FETCH=true`; only when an analyst presses *Retrieve official pages*; https and port 443 only, allow-listed hosts, redirects re-checked, nothing about this installation sent; the page is reduced to text, treated as untrusted, cached in `siem.guidance_sources`, and every retrieval is audited (`guidance.sources`). Nothing is fetched by a page view, by the AI job, or by the Slack alert (those read only stored copies).

**A step is "Documentation-supported" only when all of these hold:**
1. it is an actionable step (not confirm / assess / prepare / verify);
2. it is the *same action* as the playbook's documented one (it names the setting and its target; a different or opposite value is "contradicts");
3. a registered passage that states that action ("apply" wording) was **found on the retrieved page** (exact wording match);
4. the page is no older than 30 days and has not changed since an earlier retrieval;
5. the page applies to this host: for Windows the page itself must name the host's Windows version; for Linux upstream pages the host's kernel or package version is not collected, so the page cannot be tied to it unless a named reviewer added an entry to `reviewed_version_independent` in `sources.json` (empty by default);
6. the step cites only evidence that exists and contains no address other than a registered source.

Otherwise it is **Unverified** with the reasons named: no playbook, no source, retrieval off, not retrieved, unreachable, wording gone, no registered passage states the recommended value, not the documented action, contradicts it, stale, version unclear, platform mismatch, bad citation, unregistered address. **Sources conflict or changed** is shown when one source supports and another no longer does, or a page changed after an earlier retrieval. It is never shown as verified.

The panel keeps host data and documentation apart: each step shows the host evidence lines it relies on, then the documentation passages (publisher, title, URL, what the page applies to, whether it applies to this host, when it was checked, when the page says it was updated, the quoted passage) and a "check before acting" list. It always states that a source confirms what the documentation supports; it does not prove the host has that configuration or that the change is safe here. The Slack alert carries the same per-step verdict and the same statement.

**What can reach "Documentation-supported" today.** Windows (SMBv1, RDP NLA, UAC, the three firewall profiles) when the page names the host's Windows version, and Linux `fs.protected_hardlinks`, `fs.protected_symlinks`, `net.ipv4.tcp_syncookies` and `/etc/shadow` only when a reviewer has confirmed version independence. **Always Unverified today** (no registered passage states the recommended value): SSH settings, `kernel.randomize_va_space`, `net.ipv4.conf.all.accept_redirects`, all port-exposure findings, vulnerability, integrity and agent-health findings (no playbook or no official passage).

## Grounding, safety and privacy
* The model gets only the numbered evidence lines (and what is not known), after the gateway's redaction; it cites lines (E1…). Official documentation is whatever the product already verified for the finding (shown above the panel); the model is not asked for URLs and none are rendered from its answer.
* The API re-checks shape and sizes (`sanitizeResult`: control characters removed, only `E<n>` references, bounded lists) and drops sentences naming hosts that are not in the evidence; the browser validates again and renders everything as text.
* The model server must stay local (the gateway refuses hosted or public addresses). Logs (`component: ai-guidance`) hold ids, states, kinds and times only: no evidence, prompt or answer.
* Authorization: `ai` permission to request or cancel; `read` to see state. The repository has no tenant concept.

## Configuration needed for automatic operation
* `AI_ENABLED=true`, `OLLAMA_URL`, `OLLAMA_MODEL` (the model **pulled** on that Ollama), and the same `AI_SERVICE_TOKEN` in the api and ai services. Check: the panel's badge must say *Model ready*.
* Apply migration 024 + its grant to keep results across API restarts (otherwise they live in memory only).
* Rebuild and restart the **api** and **ui** images.
* On CPU-only servers a 3B model can need minutes per answer: if you see *Timed out*, raise `AI_TIMEOUT_S` (ai service) together with `AI_GUIDANCE_ATTEMPT_S` (api), or lower `AI_NUM_PREDICT`.

Tests: `backend/api/test/guidance_auto.test.cjs` (15), `frontend/test/guidance.test.cjs`.
