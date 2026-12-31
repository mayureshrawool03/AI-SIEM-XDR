'use strict';
// AI detection status (docs/ai-detection.md). Pure: what the detector is doing, and why each host was scanned, skipped or could not be assessed. No model, no database.
//
// A host is in exactly ONE of these states, and the page says which. They are never merged into "no findings":
//   finding              the detector reported at least one finding for it in the time range
//   analysed             the model judged a window and found nothing to report (it says the activity fits the host's normal, or the evidence is not enough)
//   no_unusual           the statistical stage compared the window with the host's own history and found nothing unusual enough to send to the model
//   building_history     the host's history is still shorter than the minimum, so its scores are damped and findings are capped: progress is shown
//   model_unavailable    a window was unusual enough to judge, but the model could not be used (Ollama down, wrong model, timeout)
//   analysis_failed      the model answered but its reply failed validation, or the evidence could not be built
//   waiting              recently analysed (cooldown), retrying after a failure (backoff) or over the per-scan model budget
//   not_selected         enough events now, but no scan recorded in this time range (the detector may be off, newly started, or at its host limit)
//   too_few_events       fewer events in the scan window than the minimum, so the detector does not look at the host
//   no_recent_events     the host sent nothing in the scan window, but its newest event is recent
//   stale_data           its newest event is more than 6 hours old
//   no_telemetry         the host has sent no event in the history period
// The detector only ever reads events from the last scan window (default 30 minutes) and compares them with the same host's previous days.
const M = require('../recommend/model');

const DEFAULTS = { interval_s: 300, window_min: 30, baseline_days: 7, min_score_pct: 50, min_events: 5, max_assets: 50, max_per_scan: 3, cooldown_s: 3600, min_history_hours: 24, min_history_events: 200, cold_factor: 0.6 };

const HOST_STATES = {
  finding: ['Finding raised', 'b-critical', 'The detector reported at least one finding for this host in the time range.'],
  analysed: ['Analysed: no finding', 'b-ok', 'The statistical stage flagged a window, the model judged it, and nothing was reported.'],
  no_unusual: ['Checked: nothing unusual', 'b-ok', "The window was compared with this host's own history and was not unusual enough to send to the model. This is a result, not a failure."],
  building_history: ['Building history', 'b-medium', 'The host has less history than the minimum, so nothing it does can be called unusual yet. Scores are damped and findings are capped until the history is long enough.'],
  model_unavailable: ['Could not assess: model unavailable', 'b-critical', 'A window was unusual enough to judge, but the model could not be used. It is NOT counted as "nothing found".'],
  analysis_failed: ['Analysis failed', 'b-critical', 'The model answered, but its reply failed validation (or the evidence could not be built), so nothing was reported. It is NOT counted as "nothing found".'],
  waiting: ['Waiting', 'b-medium', 'The host was analysed recently, is waiting to retry after a failure, or is over the per-scan model budget.'],
  not_selected: ['Eligible, not scanned', 'b-medium', 'The host has enough events now, but no scan of it is recorded in this time range.'],
  too_few_events: ['Too few events to scan', 'b-muted', 'The host had fewer events in the scan window than the minimum, so the detector does not look at it.'],
  no_recent_events: ['No recent events', 'b-muted', 'The host sent nothing in the scan window, but its newest event is recent.'],
  stale_data: ['Stale data', 'b-medium', 'The newest event from this host is more than 6 hours old, so the data is stale: nothing can be said about what it is doing now.'],
  no_telemetry: ['No telemetry', 'b-critical', 'The host has sent no event in the history period, so there is nothing to compare.'],
};

// what each recorded outcome means. group: judged | not_judged | failed
const OUTCOMES = {
  suspicious: ['Model judged: suspicious', 'judged', 'The model judged the window suspicious; its findings (if any survived validation) are listed.'],
  benign_likely: ['Model judged: benign likely', 'judged', 'The model judged the window and says the activity most likely fits ordinary operation.'],
  insufficient_evidence: ['Model judged: not enough evidence', 'judged', 'The model could not decide from the evidence it was given.'],
  below_threshold: ['Below threshold', 'not_judged', 'The window was not unusual enough compared with the same host\'s history to send to the model.'],
  deferred_budget: ['Deferred: model budget', 'not_judged', 'The window was unusual enough to judge, but the per-scan limit of model calls was already used. It is retried on a later scan.'],
  deferred_model_unavailable: ['Deferred: model unavailable', 'failed', 'The window was unusual enough to judge, but the model server could not be used in this scan.'],
  cooldown: ['Recently analysed', 'not_judged', 'This host was analysed recently and the window is not clearly worse, so it was not sent again.'],
  backoff: ['Waiting after a failure', 'failed', 'The previous analyses of this host failed; the next try is delayed (up to 30 minutes).'],
  invalid_response: ['Reply failed validation', 'failed', 'The model replied, but the reply did not match the required format or limits and was discarded.'],
  model_error: ['Model request failed', 'failed', 'The request to the model failed (see the error kind).'],
};
const ERROR_KIND = {
  unavailable: 'Ollama could not be reached.', timeout: 'The model did not answer within the time limit (AI_TIMEOUT_S).', circuit_open: 'Model calls were paused for a while after repeated failures.',
  model_missing: 'The configured model is not installed on the Ollama server.', bad_response: "Ollama's reply could not be read.", too_large: 'The reply was larger than allowed.',
  validation: 'The reply failed validation.', evidence_too_large: 'The evidence for this window could not be made small enough to send.', findings_dropped: 'The model reported findings, and every one failed the evidence checks.',
  duplicate_finding: 'The same behaviour was already reported for an overlapping window, so it was not reported again.', internal: 'The detector hit an internal error.', request_failed: 'The model server answered with an error.', '': '',
};
const errorText = (k) => (Object.prototype.hasOwnProperty.call(ERROR_KIND, k) ? ERROR_KIND[k] : 'The analysis did not complete.');
const MODEL_KINDS = ['unavailable', 'timeout', 'circuit_open', 'model_missing', 'request_failed'];
const num = (v) => Number(v) || 0;
const ago = (iso, now) => { const t = Date.parse(iso || ''); if (!Number.isFinite(t)) return 'at an unrecorded time'; const s = Math.max(0, (now - t) / 1000); return s < 120 ? 'just now' : s < 7200 ? `${Math.round(s / 60)} minutes ago` : s < 172800 ? `${Math.round(s / 3600)} hours ago` : `${Math.round(s / 86400)} days ago`; };
const cfgOf = (c) => ({ ...DEFAULTS, ...(c || {}) });

/** one host -> { state, why, history }. ctx: { now, cfg, detectorOn, events: {window, hours, events, first, last}|null, scan: last scan row in range|null, findings: n, scanned_windows: n } */
function classifyHost(h, ctx) {
  const cfg = cfgOf(ctx.cfg); const now = ctx.now; const e = ctx.events || { window: 0, hours: 0, events: 0, first: '', last: '' }; const s = ctx.scan;
  const history = { hours: num(e.hours), events: num(e.events), hours_needed: cfg.min_history_hours, events_needed: cfg.min_history_events,
    progress: Math.round(Math.min(1, num(e.hours) / cfg.min_history_hours, num(e.events) / cfg.min_history_events) * 100) / 100, enough: num(e.hours) >= cfg.min_history_hours && num(e.events) >= cfg.min_history_events };
  const out = (state, why, extra = {}) => ({ asset_id: h.asset_id, hostname: h.hostname || h.asset_id, state, why, history, window_events: num(e.window), last_event: M.iso(e.last) || '', ...extra });
  if (ctx.findings > 0) return out('finding', `${ctx.findings} finding${ctx.findings === 1 ? '' : 's'} in this time range.`, { scan: s });
  if (s) {
    const o = s.outcome; const base = { scan: s };
    if (['suspicious', 'benign_likely', 'insufficient_evidence'].includes(o)) return out('analysed', `${OUTCOMES[o][0]} at ${M.utcText(M.iso(s.ts))}${s.error_kind ? '. ' + errorText(s.error_kind) : ''}`, base);
    if (o === 'below_threshold') return Number(s.cold_start) || !history.enough
      ? out('building_history', `History ${history.hours} of ${history.hours_needed} hours and ${history.events} of ${history.events_needed} events. Its latest window scored ${num(s.anomaly_score).toFixed(2)} (damped), below the ${cfg.min_score_pct}% threshold, so it was not sent to the model.`, base)
      : out('no_unusual', `Latest window (${M.utcText(M.iso(s.ts))}, ${num(s.window_events)} events) scored ${num(s.anomaly_score).toFixed(2)} against its own history, below the ${cfg.min_score_pct}% threshold.`, base);
    if (o === 'deferred_model_unavailable' || (o === 'model_error' && MODEL_KINDS.includes(s.error_kind))) return out('model_unavailable', `${errorText(s.error_kind)} The window scored ${num(s.anomaly_score).toFixed(2)} (unusual enough to judge) at ${M.utcText(M.iso(s.ts))}.`, base);
    if (o === 'invalid_response' || o === 'model_error') return out('analysis_failed', `${errorText(s.error_kind)} (${M.utcText(M.iso(s.ts))}).`, base);
    if (o === 'cooldown') return out('waiting', `Analysed recently; not sent again unless the window gets clearly worse (cooldown ${Math.round(cfg.cooldown_s / 60)} minutes).`, base);
    if (o === 'backoff') return out('waiting', 'Earlier analyses of this host failed, so the next try is delayed (up to 30 minutes).', base);
    if (o === 'deferred_budget') return out('waiting', `Unusual enough to judge, but the limit of ${cfg.max_per_scan} model calls per scan was already used. It is retried on a later scan.`, base);
    return out('analysis_failed', `Unrecognised outcome "${o}".`, base);
  }
  if (!ctx.detectorOn) return out('not_selected', 'The detector is off, so no host is scanned.');
  if (!num(e.events)) return out('no_telemetry', `No event in the last ${cfg.baseline_days} days.`);
  if (!num(e.window)) return out(now - Date.parse(M.iso(e.last) || '') > 6 * 3600000 ? 'stale_data' : 'no_recent_events', `Its last event was ${ago(M.iso(e.last), now)}. The detector only looks at activity from the last ${cfg.window_min} minutes.`);
  if (num(e.window) < cfg.min_events) return out('too_few_events', `${num(e.window)} event${num(e.window) === 1 ? '' : 's'} in the last ${cfg.window_min} minutes; the minimum is ${cfg.min_events}.`);
  return out('not_selected', `${num(e.window)} events in the last ${cfg.window_min} minutes, but no scan of this host is recorded in this time range. The detector scans the ${cfg.max_assets} busiest hosts every ${Math.round(cfg.interval_s / 60)} minutes.`);
}

/** the detector itself -> { state, label, tone, text, action }. in: { aiEnabled, enabled, runtime (gateway /v1/runtime or null), gatewayUnreachable, lastRun, lastJudged, now } */
function detectorState(i) {
  const rt = i.runtime || {}; const d = rt.detect || {}; const cfg = cfgOf(d.config); const o = rt.ollama; const now = i.now; const run = i.lastRun;
  const s = (state, label, tone, text, action) => ({ state, label, tone, text, action: action || '' });
  if (i.aiEnabled === false) return s('ai_disabled', 'AI turned off', 'b-muted', 'AI_ENABLED=false on the API: the detector has nothing to show here. Rules and alerts are unaffected.', 'Set AI_ENABLED=true on the api and ai services to use the detector.');
  if (i.gatewayUnreachable) return s('service_unreachable', 'AI service unreachable', 'b-critical', 'The AI service did not answer, so the detector state cannot be read live. Persisted scan history below is still shown.', 'Check that the ai pod/container is running and that AI_GATEWAY_URL on the api points to it.');
  if (rt.enabled === false) return s('ai_disabled', 'AI turned off', 'b-muted', rt.reason || 'The AI service is turned off.', 'Check AI_ENABLED, OLLAMA_URL and OLLAMA_MODEL on the ai service.');
  if (d.enabled === false) return s('detector_off', 'Detector off', 'b-muted', `AI_DETECT_MODE is "${d.mode || 'off'}". No host is scanned and no finding is produced.`, 'Set AI_DETECT_MODE=shadow on the ai service and restart it.');
  if (rt.worker_running === false) return s('worker_stopped', 'Worker not running', 'b-critical', 'The AI service is up, but its background worker is not running, so no scan happens.', 'The worker needs CH_AI_PASSWORD; check the ai service log.');
  if (o && o.reachable === false) return s('model_offline', 'Ollama offline', 'b-critical', 'The AI service cannot reach Ollama. Windows that need the model are recorded as "model unavailable"; the statistical stage keeps running.', 'Start Ollama and check OLLAMA_URL (Kubernetes: the ollama pod must be Running).');
  if (o && o.model && o.model.present === false) return s('model_missing', 'Model missing', 'b-critical', `Ollama is reachable, but the model "${rt.configured_model || ''}" is not installed there.`, `Run "ollama pull ${rt.configured_model || 'qwen2.5:3b'}" on the Ollama server (scripts/pull-model.sh).`);
  const stale = run && now - Date.parse(M.iso(run.ts) || '') > Math.max(3 * cfg.interval_s * 1000, 900000);
  if (!run) return num(d.ticks) ? s('running', 'Running', 'b-ok', `The detector has scanned ${num(d.ticks)} time${num(d.ticks) === 1 ? '' : 's'} since it started (run history is not stored: apply migration 029).`, '')
    : s('waiting_first_scan', 'Waiting for the first scan', 'b-medium', `Enabled, but no scan is recorded yet. It scans every ${Math.round(cfg.interval_s / 60)} minutes after it starts.`, 'If this stays for longer than a few minutes, check the ai service log.');
  if (stale) return s('stalled', 'No recent scan', 'b-critical', `The last scan was ${ago(M.iso(run.ts), now)}, longer than three scan intervals ago.`, 'Check the ai service log: the detector loop may have stopped, or the pod restarted and is blocked.');
  if (run.outcome === 'model_unavailable' || num(d.consecutive_model_errors) >= 3) return s('model_failing', 'Model failing', 'b-critical', `The last scan could not use the model (${errorText(run.error_kind) || 'see the error below'}). Unusual windows are recorded as "model unavailable".`, 'Check Ollama health (below), then the ai service log.');
  if (run.outcome === 'error') return s('error', 'Last scan failed', 'b-critical', 'The last scan stopped with an internal error.', 'See the last error below and the ai service log.');
  return s('running', 'Running', 'b-ok', `Last scan ${ago(M.iso(run.ts), now)}: ${run.outcome === 'idle' ? 'no host had enough events to scan' : `${num(run.scans)} host window${num(run.scans) === 1 ? '' : 's'} recorded`}.`, '');
}

/** counts of hosts per state, and the same classification as a list */
function summarize(rows) {
  const counts = Object.fromEntries(Object.keys(HOST_STATES).map((k) => [k, 0])); for (const r of rows) counts[r.state] = (counts[r.state] || 0) + 1;
  return counts;
}
const DEFINITIONS = {
  hosts: 'Hosts in the inventory (siem.assets).',
  hosts_scanned: 'Hosts with at least one recorded scan window in the time range. A host is scanned only when it had enough events in the scan window.',
  windows_checked: 'Host windows recorded by the detector in the time range. One host can have many windows; each is one comparison of that host\'s last scan window with its own history.',
  findings: 'Findings the detector stored in the time range. Zero is a valid result when every window was below the threshold or judged benign: see the states below for why.',
  reviewed: 'Findings an analyst has given a verdict (true positive, false positive or needs more information).',
  never_scanned: 'High-severity rule alerts for which no detector window of that host overlapped the alert time. Usual causes: the host had too few events in the scan window, was beyond the host limit, or the detector was off or down at that time.',
};

module.exports = { classifyHost, detectorState, summarize, HOST_STATES, OUTCOMES, ERROR_KIND, DEFINITIONS, DEFAULTS, errorText, cfgOf, MODEL_KINDS };
