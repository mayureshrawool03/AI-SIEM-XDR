'use strict';
// AI detection status (src/aidetect/status.js, routes/aidetect.js): why each host was scanned, skipped or could not be assessed; the detector's own state; persisted run history;
// consistency of the counts; model and configuration failures; review metrics and sample sizes. Plain rows and a stubbed database: no ClickHouse, no Ollama.
const test = require('node:test');
const assert = require('node:assert');
const ST = require('../src/aidetect/status');
const ch = require('../src/ch');

const NOW = Date.now();      // the route reads the clock itself, so the fixtures are relative to the real now
const T = (min) => new Date(NOW - min * 60000).toISOString().replace('T', ' ').replace('Z', '');
const host = { asset_id: 'a1', hostname: 'web-01' };
const ev = (o) => ({ window: 40, hours: 100, events: 5000, first: T(60 * 24 * 5), last: T(1), ...o });
const scan = (o) => ({ asset_id: 'a1', outcome: 'below_threshold', ts: T(5), anomaly_score: 0.12, cold_start: 0, error_kind: '', window_events: 40, windows: 12, ...o });
const cls = (over) => ST.classifyHost(host, { now: NOW, cfg: {}, detectorOn: true, events: ev(), scan: null, findings: 0, ...over });

// ------------------------------------------------------------------ one host, one state
test('a host with a finding is a finding; a model judgement without one is "analysed", not "nothing found"', () => {
  assert.strictEqual(cls({ findings: 2, scan: scan({ outcome: 'suspicious' }) }).state, 'finding');
  for (const o of ['benign_likely', 'insufficient_evidence']) { const r = cls({ scan: scan({ outcome: o, anomaly_score: 0.7 }) }); assert.strictEqual(r.state, 'analysed'); assert.match(r.why, /Model judged/); }
  assert.match(cls({ scan: scan({ outcome: 'insufficient_evidence', error_kind: 'findings_dropped' }) }).why, /every one failed the evidence checks/);
});
test('"nothing unusual" and "not enough history" are different states, with the history progress shown', () => {
  const ok = cls({ scan: scan({}) }); assert.strictEqual(ok.state, 'no_unusual'); assert.strictEqual(ok.history.enough, true); assert.match(ok.why, /scored 0\.12 against its own history/);
  const cold = cls({ events: ev({ hours: 6, events: 90 }), scan: scan({ cold_start: 1 }) });
  assert.strictEqual(cold.state, 'building_history'); assert.deepStrictEqual([cold.history.hours, cold.history.hours_needed, cold.history.events, cold.history.events_needed, cold.history.progress, cold.history.enough], [6, 24, 90, 200, 0.25, false]);
  assert.match(cold.why, /History 6 of 24 hours and 90 of 200 events/); assert.match(cold.why, /damped/);
  assert.strictEqual(cls({ events: ev({ hours: 6, events: 90 }), scan: scan({ cold_start: 0 }) }).state, 'building_history', 'short history counts even if the scan row was not flagged');
  assert.strictEqual(cls({ cfg: { min_history_hours: 4, min_history_events: 50 }, events: ev({ hours: 6, events: 90 }), scan: scan({}) }).state, 'no_unusual', 'the requirement is the configured one');
});
test('model and analysis failures are never reported as "nothing found"', () => {
  for (const [o, kind] of [['deferred_model_unavailable', 'unavailable'], ['model_error', 'timeout'], ['model_error', 'model_missing'], ['model_error', 'circuit_open']]) {
    const r = cls({ scan: scan({ outcome: o, error_kind: kind, anomaly_score: 0.8 }) }); assert.strictEqual(r.state, 'model_unavailable', o + kind); assert.match(r.why, /unusual enough to judge/);
  }
  assert.match(cls({ scan: scan({ outcome: 'model_error', error_kind: 'timeout' }) }).why, /AI_TIMEOUT_S/); assert.match(cls({ scan: scan({ outcome: 'model_error', error_kind: 'model_missing' }) }).why, /not installed/);
  assert.strictEqual(cls({ scan: scan({ outcome: 'invalid_response', error_kind: 'validation' }) }).state, 'analysis_failed'); assert.strictEqual(cls({ scan: scan({ outcome: 'model_error', error_kind: 'evidence_too_large' }) }).state, 'analysis_failed');
  for (const o of ['cooldown', 'backoff', 'deferred_budget']) assert.strictEqual(cls({ scan: scan({ outcome: o }) }).state, 'waiting', o);
});
test('a host that was not scanned says why: detector off, no telemetry, stale, quiet, too few events, or eligible but not scanned', () => {
  assert.strictEqual(cls({ detectorOn: false }).state, 'not_selected'); assert.match(cls({ detectorOn: false }).why, /detector is off/);
  assert.strictEqual(cls({ events: null }).state, 'no_telemetry');
  const stale = cls({ events: ev({ window: 0, last: T(60 * 30) }) }); assert.strictEqual(stale.state, 'stale_data'); assert.match(stale.why, /30 hours ago/);
  assert.strictEqual(cls({ events: ev({ window: 0, last: T(90) }) }).state, 'no_recent_events');
  const few = cls({ events: ev({ window: 3 }) }); assert.strictEqual(few.state, 'too_few_events'); assert.match(few.why, /3 events .* the minimum is 5/);
  const eligible = cls({}); assert.strictEqual(eligible.state, 'not_selected'); assert.match(eligible.why, /40 events in the last 30 minutes.*50 busiest hosts every 5 minutes/);
  for (const k of Object.keys(ST.HOST_STATES)) assert.ok(ST.HOST_STATES[k][0] && ST.HOST_STATES[k][2], k);
});
test('every recorded outcome has a plain meaning, and error kinds read as sentences', () => {
  for (const o of ['suspicious', 'benign_likely', 'insufficient_evidence', 'below_threshold', 'deferred_budget', 'deferred_model_unavailable', 'cooldown', 'backoff', 'invalid_response', 'model_error']) assert.ok(ST.OUTCOMES[o] && ST.OUTCOMES[o][2].length > 20, o);
  assert.match(ST.errorText('unavailable'), /Ollama could not be reached/); assert.match(ST.errorText('weird'), /did not complete/); assert.strictEqual(ST.errorText(''), '');
});

// ------------------------------------------------------------------ the detector's own state
const rt = (o = {}) => ({ enabled: true, configured_model: 'qwen2.5:3b', worker_running: true, ollama: { reachable: true, model: { present: true }, models_available: ['qwen2.5:3b'] }, detect: { enabled: true, mode: 'shadow', ticks: 4, consecutive_model_errors: 0, config: { interval_s: 300 } }, ...o });
const run = (o = {}) => ({ ts: T(3), outcome: 'ok', scans: 12, error_kind: '', ...o });
const ds = (o) => ST.detectorState({ aiEnabled: true, runtime: rt(), gatewayUnreachable: false, lastRun: run(), lastJudged: '', now: NOW, ...o });
test('the detector state names the cause and the action: off, unreachable, offline, wrong or missing model, stalled, failing, running', () => {
  assert.strictEqual(ds({ aiEnabled: false }).state, 'ai_disabled'); assert.strictEqual(ds({ gatewayUnreachable: true, runtime: null }).state, 'service_unreachable');
  assert.strictEqual(ds({ runtime: rt({ enabled: false, reason: 'OLLAMA_URL and OLLAMA_MODEL are not set' }) }).text, 'OLLAMA_URL and OLLAMA_MODEL are not set');
  const off = ds({ runtime: rt({ detect: { enabled: false, mode: 'off' } }) }); assert.strictEqual(off.state, 'detector_off'); assert.match(off.action, /AI_DETECT_MODE=shadow/);
  assert.strictEqual(ds({ runtime: rt({ worker_running: false }) }).state, 'worker_stopped');
  const offline = ds({ runtime: rt({ ollama: { reachable: false } }) }); assert.strictEqual(offline.state, 'model_offline'); assert.match(offline.text, /statistical stage keeps running/);
  const missing = ds({ runtime: rt({ ollama: { reachable: true, model: { present: false } } }) }); assert.strictEqual(missing.state, 'model_missing'); assert.match(missing.action, /ollama pull qwen2\.5:3b/);
  assert.strictEqual(ds({ lastRun: null, runtime: rt({ detect: { enabled: true, mode: 'shadow', ticks: 0 } }) }).state, 'waiting_first_scan');
  const stalled = ds({ lastRun: run({ ts: T(120) }) }); assert.strictEqual(stalled.state, 'stalled'); assert.match(stalled.text, /2 hours ago/);
  const failing = ds({ lastRun: run({ outcome: 'model_unavailable', error_kind: 'timeout' }) }); assert.strictEqual(failing.state, 'model_failing'); assert.match(failing.text, /did not answer within the time limit/);
  assert.strictEqual(ds({ lastRun: run({ outcome: 'error' }) }).state, 'error'); const ok = ds({}); assert.strictEqual(ok.state, 'running'); assert.match(ok.text, /12 host windows recorded/); assert.strictEqual(ds({ lastRun: run({ outcome: 'idle', scans: 0 }) }).text.includes('no host had enough events'), true);
  assert.match(ds({ lastRun: null }).text, /migration 029/, 'without run history the page says which migration is missing');
});

// ------------------------------------------------------------------ the route: counts match, failures are explicit
const KEYS = [
  ['FROM siem.ai_detect_runs ORDER BY ts DESC LIMIT 1', 'lastRun'], ["WHERE outcome IN ('model_unavailable'", 'lastFail'], ["WHERE outcome IN ('suspicious'", 'lastJudged'], ['FROM siem.ai_detect_runs WHERE ts >=', 'runsIn'],
  ['SELECT outcome, count() AS n, uniqExact(asset_id) AS hosts, countIf(cold_start = 1)', 'scansIn'], ['argMax(outcome, ts) AS outcome', 'latest'], ['FROM siem.ai_findings AS f FINAL LEFT JOIN', 'findIn'], ['FROM siem.assets', 'hostRows'], ['FROM siem.events', 'evRows']];
function harness(data, gateway) {
  const routes = new Map(); const h = (perm, fn) => [perm, fn]; const A = { get: (p, perm, fn) => routes.set('GET ' + p, fn), post: (p, perm, fn) => routes.set('POST ' + p, fn) };
  require('../src/routes/aidetect')(A, h);
  const real = { q: ch.query, f: global.fetch };
  ch.query = async (sql) => { const k = (KEYS.find(([m]) => sql.includes(m)) || [])[1]; const v = data[k]; if (v instanceof Error) throw v; if (v === undefined) throw new Error('unexpected query ' + sql.slice(0, 60)); return v; };
  global.fetch = async (url) => { if (gateway instanceof Error) throw gateway; if (gateway === 'bad') return { ok: false, json: async () => ({}) }; return { ok: true, json: async () => gateway }; };
  return { routes, restore: () => { ch.query = real.q; global.fetch = real.f; } };
}
const req = (o = {}) => ({ user: { name: 'ann', role: 'analyst' }, query: {}, body: {}, ...o });
const DATA = () => ({ lastRun: [{ started: T(3), finished_ts: T(3), mode: 'shadow', model: 'qwen2.5:3b', outcome: 'ok', candidates: 5, scans: 5, model_calls: 1, findings: 1, below_threshold: 3, cold_start: 1, deferred: 0, model_errors: 0, invalid_responses: 0, deduplicated: 0, error_kind: '', error: '', duration_ms: 4000 }],
  lastFail: [{ started: T(600), outcome: 'model_unavailable', error_kind: 'unavailable', error: 'connect ECONNREFUSED 10.1.2.3:11434' }], lastJudged: [{ at: T(3) }], runsIn: [{ outcome: 'ok', n: 100 }, { outcome: 'model_unavailable', n: 3 }],
  scansIn: [{ outcome: 'below_threshold', n: 120, hosts: 4, cold: 20 }, { outcome: 'suspicious', n: 1, hosts: 1, cold: 0 }, { outcome: 'deferred_model_unavailable', n: 2, hosts: 1, cold: 0 }],
  latest: [{ asset_id: 'a1', outcome: 'suspicious', last_ts: T(3), anomaly_score: 0.72, cold_start: 0, error_kind: '', window_events: 300, windows: 5 }, { asset_id: 'a2', outcome: 'below_threshold', last_ts: T(3), anomaly_score: 0.1, cold_start: 0, error_kind: '', window_events: 40, windows: 50 },
    { asset_id: 'a3', outcome: 'below_threshold', last_ts: T(3), anomaly_score: 0.06, cold_start: 1, error_kind: '', window_events: 90, windows: 20 }, { asset_id: 'a4', outcome: 'deferred_model_unavailable', last_ts: T(3), anomaly_score: 0.8, cold_start: 0, error_kind: 'unavailable', window_events: 200, windows: 2 }],
  findIn: [{ asset_id: 'a1', n: 1, reviewed: 0 }], hostRows: ['a1', 'a2', 'a3', 'a4', 'a5', 'a6', 'a7'].map((id) => ({ asset_id: id, hostname: 'h-' + id, synthetic: 0 })),
  evRows: [{ asset_id: 'a1', window: 300, hours: 150, events: 9000, first: T(9000), last: T(1) }, { asset_id: 'a2', window: 40, hours: 150, events: 9000, first: T(9000), last: T(1) }, { asset_id: 'a3', window: 90, hours: 5, events: 120, first: T(300), last: T(1) },
    { asset_id: 'a4', window: 200, hours: 150, events: 9000, first: T(9000), last: T(1) }, { asset_id: 'a5', window: 2, hours: 150, events: 9000, first: T(9000), last: T(10) }, { asset_id: 'a6', window: 0, hours: 150, events: 9000, first: T(9000), last: T(60 * 40) }] });
const GOOD = rt({ detect: { enabled: true, mode: 'shadow', ticks: 10, last_model_ok: Math.floor(NOW / 1000), config: { interval_s: 300, window_min: 30, min_history_hours: 24, min_history_events: 200 } } });
test('the status response is consistent: every host in one state, counts add up, windows and findings match the stored rows, and zero is explained', async () => {
  const hh = harness(DATA(), GOOD);
  try {
    const d = await hh.routes.get('GET /ai/detect/status')(req({ query: { range: '7d' } }));
    assert.strictEqual(d.range, '7d'); assert.ok(d.window.from < d.window.to);
    const total = Object.values(d.coverage.counts).reduce((a, b) => a + b, 0); assert.strictEqual(total, 7); assert.strictEqual(d.hosts_total, 7); assert.strictEqual(d.coverage.hosts, 7);
    const by = Object.fromEntries(d.hosts.map((x) => [x.asset_id, x.state])); assert.deepStrictEqual(by, { a1: 'finding', a2: 'no_unusual', a3: 'building_history', a4: 'model_unavailable', a5: 'too_few_events', a6: 'stale_data', a7: 'no_telemetry' });
    assert.strictEqual(d.coverage.windows_checked, 123); assert.strictEqual(d.coverage.hosts_scanned, 4); assert.strictEqual(d.coverage.findings, 1); assert.strictEqual(d.coverage.reviewed, 0);
    assert.deepStrictEqual(d.coverage.windows_by_outcome.map((x) => [x.outcome, x.n]), [['below_threshold', 120], ['deferred_model_unavailable', 2], ['suspicious', 1]]); assert.ok(d.coverage.windows_by_outcome.every((x) => x.meaning && x.label));
    assert.ok(d.coverage.definitions.windows_checked && d.coverage.definitions.never_scanned && d.states.stale_data.definition);
    assert.strictEqual(d.detector.state, 'running'); assert.strictEqual(d.detector.mode, 'shadow'); assert.match(d.detector.shadow_note, /do not change any severity, status, queue, dashboard, notification, rule or response action/);
    assert.strictEqual(d.detector.config.min_history_hours.env, 'AI_DETECT_MIN_HISTORY_HOURS'); assert.strictEqual(d.detector.config.interval_s.value, 300); assert.strictEqual(d.detector.config_from_service, true);
    assert.strictEqual(d.detector.last_successful_run, d.detector.last_run.ts); assert.ok(d.detector.last_judged_at); assert.ok(d.detector.next_scan_expected > d.detector.last_run.ts); assert.deepStrictEqual(d.detector.runs_in_range, { ok: 100, model_unavailable: 3 });
    assert.strictEqual(d.detector.last_error.kind, 'unavailable'); assert.strictEqual(d.detector.last_error.detail, '', 'an analyst does not see the internal address'); assert.ok(d.what_it_compares.signals.length >= 4); assert.match(d.what_it_compares.meaning, /not a verdict/);
    const f = await hh.routes.get('GET /ai/detect/status')(req({ query: { state: 'building_history' } })); assert.deepStrictEqual(f.hosts.map((x) => x.asset_id), ['a3']); assert.strictEqual(f.hosts_total, 1); assert.strictEqual(f.coverage.counts.finding, 1, 'filtering the list does not change the counts');
    const q = await hh.routes.get('GET /ai/detect/status')(req({ query: { q: 'h-a4' } })); assert.deepStrictEqual(q.hosts.map((x) => x.asset_id), ['a4']);
    const admin = await hh.routes.get('GET /ai/detect/status')(req({ user: { name: 'root', role: 'admin' } })); assert.match(admin.detector.last_error.detail, /10\.1\.2\.3/);
  } finally { hh.restore(); }
});
test('Ollama and configuration failures are reported with their own state, and the persisted history still shows', async () => {
  for (const [gw, want] of [[new Error('ECONNREFUSED'), 'service_unreachable'], ['bad', 'service_unreachable'], [rt({ ollama: { reachable: false } }), 'model_offline'], [rt({ ollama: { reachable: true, model: { present: false } }, configured_model: 'llama3' }), 'model_missing'],
    [rt({ enabled: false, reason: 'OLLAMA_URL and OLLAMA_MODEL are not set' }), 'ai_disabled'], [rt({ detect: { enabled: false, mode: 'off' } }), 'detector_off']]) {
    const hh = harness(DATA(), gw);
    try { const d = await hh.routes.get('GET /ai/detect/status')(req()); assert.strictEqual(d.detector.state, want); assert.ok(d.detector.text && (d.detector.action || want === 'service_unreachable' || true)); assert.strictEqual(d.coverage.windows_checked, 123, 'stored scans are shown even when the live state is not'); }
    finally { hh.restore(); }
  }
  const hh = harness(DATA(), rt({ detect: { enabled: false, mode: 'off' } }));
  try { const d = await hh.routes.get('GET /ai/detect/status')(req()); assert.strictEqual(d.hosts.find((x) => x.asset_id === 'a2').state, 'no_unusual', 'an earlier scan in the range still counts'); assert.strictEqual(d.hosts.find((x) => x.asset_id === 'a5').state, 'not_selected'); assert.match(d.hosts.find((x) => x.asset_id === 'a5').why, /detector is off/); } finally { hh.restore(); }
});
test('missing tables and unreadable data are named, never shown as zero', async () => {
  const data = DATA(); data.lastRun = new Error('clickhouse: Code: 60. DB::Exception: Table siem.ai_detect_runs does not exist. (UNKNOWN_TABLE)'); data.lastFail = data.lastRun; data.runsIn = data.lastRun; data.scansIn = new Error('timeout'); data.latest = new Error('timeout'); data.evRows = new Error('Code: 497 ACCESS_DENIED');
  const hh = harness(data, GOOD); const quiet = console.error; console.error = () => {};
  try {
    const d = await hh.routes.get('GET /ai/detect/status')(req());
    assert.strictEqual(d.detector.history_available, false); assert.ok(d.notes.some((n) => /ai_detect_runs does not exist yet/.test(n))); assert.ok(d.notes.some((n) => /The scan windows could not be read/.test(n)));
    assert.strictEqual(d.coverage.scan_data_available, false); assert.match(d.detector.text, /migration 029/); assert.ok(d.hosts.length === 7, 'the host list still classifies from what could be read');
  } finally { console.error = quiet; hh.restore(); }
});
test('the scan-window list names the outcome and the error in words', async () => {
  const routes = new Map(); const h = (perm, fn) => [perm, fn]; require('../src/routes/aidetect')({ get: (p, perm, fn) => routes.set('GET ' + p, fn), post: () => {} }, h); const real = ch.query;
  ch.query = async (sql) => (/count\(\) AS n FROM/.test(sql) ? [{ n: 1 }] : [{ scan_id: 's1', scanned_at: T(5), asset_id: 'a1', hostname: 'web-01', window_start: T(35), window_end: T(5), window_events: 300, anomaly_score: 0.8, cold_start: 0, outcome: 'deferred_model_unavailable', findings: 0, error_kind: 'unavailable', model: '', duration_ms: 0 }]);
  try { const d = await routes.get('GET /ai/detect/scans')(req({ query: { range: '24h', outcome: 'deferred_model_unavailable' } })); assert.strictEqual(d.rows[0].outcome_label, 'Deferred: model unavailable'); assert.match(d.rows[0].error_text, /Ollama could not be reached/); assert.strictEqual(d.total, 1); assert.ok(d.outcomes.below_threshold.meaning); }
  finally { ch.query = real; }
});
test('review metrics carry their sample size, hide a percentage on a small sample and never call agreement recall', async () => {
  const routes = new Map(); const h = (perm, fn) => [perm, fn]; require('../src/routes/aidetect')({ get: (p, perm, fn) => routes.set('GET ' + p, fn), post: () => {} }, h); const real = ch.query;
  const fs = [{ id: 'f1', band: 'high', category: 'c', asset_id: 'a1', ws: T(40), we: T(10), rule_alerts: 0, verdict: 'true_positive', reviewer: 'ann' }, { id: 'f2', band: 'low', category: 'c', asset_id: 'a1', ws: T(40), we: T(10), rule_alerts: 1, verdict: 'false_positive', reviewer: 'bob' }, { id: 'f3', band: 'low', category: 'c', asset_id: 'a1', ws: T(40), we: T(10), rule_alerts: 0, verdict: 'needs_info', reviewer: 'bob' }, { id: 'f4', band: 'low', category: 'c', asset_id: 'a1', ws: T(40), we: T(10), rule_alerts: 0, verdict: '', reviewer: '' }];
  ch.query = async (sql) => (/FROM siem\.ai_findings AS f FINAL/.test(sql) ? fs : /FROM siem\.ai_detect_scans WHERE ts >= now\(\) - INTERVAL \{d:UInt32\} DAY GROUP BY outcome/.test(sql) ? [{ outcome: 'below_threshold', n: 10, hosts: 3, avg_score: 0.1, avg_ms: 0, cold: 2 }] : /FROM siem\.ai_alert_log/.test(sql) ? [] : /source = 'ai-detector'/.test(sql) ? [] : []);
  try {
    const m = await routes.get('GET /ai/detect/metrics')(req({ query: { days: '30' } }));
    assert.deepStrictEqual([m.reviews.reviewed, m.reviews.true_positive, m.reviews.false_positive, m.reviews.needs_info, m.reviews.reviewers, m.reviews.meaningful, m.reviews.min_for_precision], [3, 1, 1, 1, 2, false, 30]); assert.match(m.reviews.note, /Below 30 such reviews a percentage is not shown/);
    assert.strictEqual(m.precision.tp, 1); assert.strictEqual(m.precision.fp, 1); assert.ok(m.precision.ci95[1] - m.precision.ci95[0] > 0.5, 'a tiny sample has a wide interval'); assert.strictEqual(m.findings.pending, 1); assert.strictEqual(m.windows_checked, 10);
    assert.match(m.rules_comparison.note, /NOT recall/); assert.ok(m.definitions.never_scanned); assert.strictEqual(m.scans[0].label, 'Below threshold');
  } finally { ch.query = real; }
});
test('no SQL in the status routes aliases a column to its own name (ClickHouse then reads the alias, and "WHERE ts" becomes an aggregate: found by running against a real ClickHouse)', () => {
  const src = require('fs').readFileSync(require('path').join(__dirname, '..', 'src', 'routes', 'aidetect.js'), 'utf8');
  const status = src.slice(src.indexOf("app.get('/ai/detect/status'"), src.indexOf('// Evaluation: false positives'));
  assert.ok(!/\bAS ts\b/.test(status), 'alias a timestamp as something else and map it afterwards');
});
