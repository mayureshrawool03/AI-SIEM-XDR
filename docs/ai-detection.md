# AI detection (shadow mode)

The AI detector compares each host's events from the last scan window with **the same host's own previous days**, and lets a local model (Ollama, `qwen2.5:3b`) judge whether the difference fits an attack pattern. A **finding** means "this host did something unusual compared with its own history, and a model thinks it is worth a look". It is a hypothesis for a person to check: not a verdict, not a detected attack, not proof of intent.

**Shadow mode (the default, `AI_DETECT_MODE=shadow`)**: findings stay on AI Analysis > AI detections. They are not alerts and change no severity, status, queue, dashboard, notification, rule or response action. Only `AI_DETECT_MODE=alerts` lets a finding that passes the policy gates become ONE separate, AI-labelled alert. The detector writes only `siem.ai_findings`, `siem.ai_detect_scans`, `siem.ai_detect_runs`, `siem.ai_alert_log` (and alerts only in `alerts` mode).

## The pipeline

1. Every `AI_DETECT_INTERVAL_SEC` (300) the detector takes the hosts with at least `AI_DETECT_MIN_EVENTS` (5) events in the last `AI_DETECT_WINDOW_MIN` (30) minutes, busiest first, at most `AI_DETECT_MAX_ASSETS` (50).
2. **Statistical stage** (no model): each window is scored 0 to 1 against the same host's previous `AI_DETECT_BASELINE_DAYS` (7) days: event volume per hour, message patterns, source addresses, users and processes never seen before, unusual hour. A host with less history than `AI_DETECT_MIN_HISTORY_HOURS` (24 hours with data) or `AI_DETECT_MIN_HISTORY_EVENTS` (200 events) is **building history**: its score is multiplied by 0.6 and its findings are capped.
3. Windows scoring below `AI_DETECT_MIN_SCORE_PCT` (50%) are recorded as `below_threshold` and **not sent to the model**. This is the usual outcome.
4. At most `AI_DETECT_MAX_PER_SCAN` (3) windows per scan go to the model (`suspicious`, `benign_likely` or `insufficient_evidence`). The reply is validated: every finding must cite evidence that was supplied; unsupported claims are removed.
5. Findings are stored (one per host, 30-minute window bucket and behaviour category). Every window and every scan is recorded.

## Why "0 findings" happens, and how to tell the causes apart

Zero is a valid result. The tab never hides it and always says which of these it is (counts come from the API, for the chosen time range):

| Host state | Meaning |
|---|---|
| Finding raised | at least one finding in the range |
| Analysed: no finding | the model judged the window and reported nothing |
| **Checked: nothing unusual** | scored below the threshold against its own history: a result |
| **Building history** | history shorter than the minimum; progress (hours and events) is shown |
| **Could not assess: model unavailable** | an unusual window could not be judged (Ollama down, model missing, timeout). Not "nothing found" |
| **Analysis failed** | the model replied but the reply failed validation (or the evidence did not fit) |
| Waiting | recently analysed (cooldown), retrying after a failure, or over the per-scan budget |
| Eligible, not scanned | enough events now, but no scan recorded in the range |
| Too few events to scan | fewer than the minimum in the scan window |
| No recent events / **Stale data** | nothing in the scan window / newest event older than 6 hours |
| **No telemetry** | no event in the history period |

"Hosts scanned" and "windows checked" are different numbers: a host has many windows. "Never scanned" (in the quality figures) means a high-severity rule alert for which no detector window of that host overlapped the alert time; usual causes are too few events, the host limit, or the detector being off or down.

## The Detector status panel

Mode, model and Ollama health, last scan, last successful scan, last window judged by the model, last error, next scan, and the settings with their environment variables. **It comes from two places**: the AI service (live: mode, Ollama reachable, model installed) and the new run history in `siem.ai_detect_runs` (migration 029), which survives restarts. States: AI turned off, AI service unreachable, detector off, worker not running, Ollama offline, model missing, waiting for first scan, no recent scan (older than three intervals), model failing, last scan failed, running.

**Check Ollama and the model**
```
curl -s http://<ollama-host>:11434/api/tags                       # reachable; lists installed models
ollama list                                                       # must show the same name as OLLAMA_MODEL (qwen2.5:3b)
kubectl -n kavach exec deploy/ollama -- ollama list
kubectl -n kavach exec deploy/ai -- printenv OLLAMA_URL OLLAMA_MODEL AI_ENABLED AI_DETECT_MODE
kubectl -n kavach logs deploy/ai --since=1h | grep -iE "detect|ollama"
kubectl -n kavach exec deploy/ollama -- ollama pull qwen2.5:3b    # if the model is missing
```
Failures are recorded with their kind: `unavailable`, `timeout` (raise `AI_TIMEOUT_S`), `model_missing`, `circuit_open`, `validation` (reply rejected), `findings_dropped` (every finding failed the evidence checks), `evidence_too_large`, `duplicate_finding`.

## Review and quality

An analyst opens a finding (a drawer, or a full page at `#/open?panel=ai-detection&id=…`) and records **true positive**, **false positive** (a reason is required) or **needs more information**, stored with the reviewer and the time in `siem.ai_finding_reviews`, separate from the model output and every alert. A verdict changes no alert, rule or status. The finding shows the window, the statistics against the host's own history (the signals), the baseline, the cited events and the model's explanation, labelled as a hypothesis.

Quality figures always show their sample: precision uses only true/false verdicts and shows **no percentage below 30 of them** (a 95% Wilson interval is shown beside it); "agreement with rules" is the share of high-severity rule alerts, on scanned hosts, that the detector also flagged. It is **not recall**: true recall needs labelled attacks.

## What changed in this revision (root cause of "0 findings, nothing explained")

Zero findings is expected when windows are not unusual, histories are young, or hosts have too few events. What was wrong is that the tab could not say so, and that several real conditions looked identical to "nothing found":

- A model outage (Ollama down, wrong model, timeout) **stopped the scan at the first host**: the other hosts were not recorded at all. The statistical stage needs no model, so now every host is still recorded; windows that needed the model are `deferred_model_unavailable`, and the run is recorded as `model_unavailable`.
- The baseline divided a young host's events by the full 7 days (168 hours), counting every hour before the host existed as quiet; its normal rate was understated and spikes overstated. It now uses the history the host actually has.
- The same behaviour could be stored as several findings because the model's wording of the title was part of the id. The id is now host + window bucket + category; one behaviour is reported once per scan, and not again for an overlapping window (`duplicate_finding`).
- A reply whose findings all failed the evidence checks was indistinguishable from "insufficient evidence"; it is now `findings_dropped`.
- Hosts that were never considered (too few events, no recent events, beyond the host limit) left no trace; their state is now derived and shown with the reason.
- The detector's counters were in memory only; scan runs are now in `siem.ai_detect_runs`.
- The minimum history (24 hours, 200 events) is now configurable (`AI_DETECT_MIN_HISTORY_HOURS`, `AI_DETECT_MIN_HISTORY_EVENTS`).

## Deploying this revision

1. Apply `db/clickhouse/migrations/029_ai_detect_runs.sql` and `db/clickhouse/grants/ai_detect_runs.grant.sql` (the compose stack's migrate service does both). Without them the detector still works and the status panel says run history is missing.
2. Rebuild and roll out the **ai** and **api** and **ui** images.

## Verification and limits

`backend/tests/test_ai_detect.py` (stubs: history, outage, validation, dedup, run record), `backend/api/test/aidetect.test.cjs`, `frontend/test/aidetect.test.cjs`. `backend/tests/ai_detect_pipeline_check.py` runs the real detector against a real ClickHouse with a scripted Ollama (`backend/tests/fake_ollama.py`): not part of CI. **Not verified: a real Ollama model.** The scoring weights are heuristics, not learned. Findings measured against analyst verdicts need weeks of shadow-mode data on your estate.
