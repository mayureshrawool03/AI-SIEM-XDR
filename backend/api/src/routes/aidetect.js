'use strict';
// AI anomaly detection findings (docs/ai-detection.md). Findings live in their own tables. The detector (ai service) alone decides, by AI_DETECT_MODE, whether a finding
// also becomes an AI-labelled alert; this file never writes alerts. Its only write is the analyst's verdict on a finding (siem.ai_finding_reviews), the ground truth used to
// measure false positives. Nothing here, or anywhere, acts on a system.
const fmt = require('../eventfmt');
const ch = require('../ch');
const audit = require('../audit');
const auth = require('../auth');
const ST = require('../aidetect/status');
const M = require('../recommend/model');

const LABEL = 'AI-generated finding for analyst review. It is an advisory hypothesis from a statistical comparison with this host\'s own history plus a language-model judgement, '
  + 'not a rule match and not a confirmed security fact. It does not change any existing alert, status or notification, and nothing acts on any system. '
  + '(Only when AI_DETECT_MODE=alerts, a finding that passes the policy gates also produces one separate alert labelled AI-generated.)';
const VERDICTS = ['true_positive', 'false_positive', 'needs_info'];
const MIN_REVIEWED_FOR_PRECISION = 30;
const BANDS = ['low', 'medium', 'high', 'critical'];
const J = (v, d) => { try { return v ? JSON.parse(v) : d; } catch { return d; } };
// 95% Wilson score interval: honest about small samples (precision from 4 reviews is not "100%")
const wilson = (k, n) => {
  if (!n) return null; const z = 1.96, p = k / n, d = 1 + (z * z) / n; const c = (p + (z * z) / (2 * n)) / d; const m = (z * Math.sqrt((p * (1 - p)) / n + (z * z) / (4 * n * n))) / d;
  return [Math.max(0, c - m), Math.min(1, c + m)].map((x) => Math.round(x * 1000) / 1000);
};
const prec = (tp, fp) => ({ tp, fp, precision: tp + fp ? Math.round((tp / (tp + fp)) * 1000) / 1000 : null, ci95: wilson(tp, tp + fp) });
const REVIEW = `(SELECT finding_id, argMax(verdict, reviewed_ts) AS v_verdict, argMax(note, reviewed_ts) AS v_note, argMax(reviewed_by, reviewed_ts) AS v_by, max(reviewed_ts) AS v_ts FROM siem.ai_finding_reviews GROUP BY finding_id)`;

module.exports = (app, h) => {
  app.get('/ai/detections', ...h('read', async (req) => {
    const c = ['1']; const p = {};
    const rv = String(req.query.review || 'all');
    if (rv === 'pending') c.push("r.v_verdict = ''"); else if (VERDICTS.includes(rv)) { p.rv = rv; c.push('r.v_verdict = {rv:String}'); }
    if (BANDS.includes(String(req.query.band || ''))) { p.band = req.query.band; c.push('f.risk_band = {band:String}'); }
    if (req.query.asset) { p.asset = String(req.query.asset).slice(0, 120); c.push('f.asset_id = {asset:String}'); }
    if (req.query.demo === 'hide') c.push('f.synthetic = 0'); else if (req.query.demo === 'only') c.push('f.synthetic = 1');
    const lim = Math.min(Math.max(parseInt(req.query.limit || '50', 10) || 50, 1), 200); const off = Math.max(parseInt(req.query.offset || '0', 10) || 0, 0);
    const where = c.join(' AND ');
    const [rows, tot] = await Promise.all([
      ch.query(`SELECT f.finding_id AS finding_id, f.ts AS ts, f.asset_id AS asset_id, f.hostname AS hostname, f.window_start AS window_start, f.window_end AS window_end, f.anomaly_score AS anomaly_score,
          f.risk_score AS risk_score, f.risk_band AS risk_band, f.confidence AS confidence, f.category AS category, f.title AS title, f.mitre_ids AS mitre_ids, f.model AS model, f.mode AS mode,
          length(f.rule_alert_ids) AS rule_alerts, JSONLength(f.validation, 'warnings') AS warnings, f.synthetic AS synthetic, r.v_verdict AS review, r.v_by AS reviewed_by, r.v_ts AS reviewed_ts
        FROM siem.ai_findings AS f FINAL LEFT JOIN ${REVIEW} AS r ON r.finding_id = f.finding_id WHERE ${where} ORDER BY f.risk_score DESC, f.ts DESC LIMIT ${lim} OFFSET ${off}`, p),
      ch.query(`SELECT count() AS n FROM siem.ai_findings AS f FINAL LEFT JOIN ${REVIEW} AS r ON r.finding_id = f.finding_id WHERE ${where}`, p)]);
    return { label: LABEL, total: Number(tot[0].n), limit: lim, offset: off, rows };
  }));

  app.get('/ai/detections/:id', ...h('read', async (req) => {
    const f = (await ch.query(`SELECT f.*, r.v_verdict AS review, r.v_note AS review_note, r.v_by AS reviewed_by, r.v_ts AS reviewed_ts
      FROM siem.ai_findings AS f FINAL LEFT JOIN ${REVIEW} AS r ON r.finding_id = f.finding_id WHERE f.finding_id = {id:String} LIMIT 1`, { id: req.params.id }))[0];
    if (!f) return { __status: 404, error: 'finding not found' };
    const refs = J(f.refs, {}); const eids = Object.values(refs).filter((x) => x.type === 'event').map((x) => x.id);
    const [events, alerts] = await Promise.all([
      eids.length ? ch.query(`SELECT event_id, ts, family, severity, rule_id, message, user, src_ip, process FROM siem.events WHERE asset_id = {a:String} AND event_id IN {ids:Array(String)}
        AND ts BETWEEN {ws:DateTime64(3)} - INTERVAL 1 HOUR AND {we:DateTime64(3)} + INTERVAL 1 HOUR`, { a: f.asset_id, ids: eids, ws: f.window_start, we: f.window_end }) : [],
      f.rule_alert_ids.length ? ch.query('SELECT alert_id, ts, rule_id, level, description FROM siem.alerts WHERE alert_id IN {ids:Array(String)} ORDER BY level DESC LIMIT 20', { ids: f.rule_alert_ids }) : []]);
    for (const e of events) e.readable = fmt.formatEvent(e);
    const { evidence, refs: _r, features, result, validation, sanitization, ...flat } = f;
    return { label: LABEL, finding: { ...flat, refs, features: J(features, {}), result: J(result, {}), validation: J(validation, {}), sanitization: J(sanitization, {}), evidence: J(evidence, {}) },
      events, rule_alerts: alerts };
  }));

  app.post('/ai/detections/:id/review', ...h('feedback', async (req) => {
    const b = req.body || {};
    if (!VERDICTS.includes(b.verdict)) return { __status: 400, error: `verdict must be one of ${VERDICTS.join(', ')}` };
    const note = String(b.note || '').trim().slice(0, 500);
    if (b.verdict === 'false_positive' && note.length < 5) return { __status: 400, error: 'say briefly why this is a false positive (at least 5 characters); it is used to improve detection' };
    const f = (await ch.query('SELECT finding_id FROM siem.ai_findings FINAL WHERE finding_id = {id:String} LIMIT 1', { id: req.params.id }))[0];
    if (!f) return { __status: 404, error: 'finding not found' };
    await ch.insert('ai_finding_reviews', [{ finding_id: req.params.id, verdict: b.verdict, note, reviewed_by: req.user.name, reviewed_ts: ch.ts(new Date()) }]);
    audit.log(req, 'ai.detection.review', req.params.id, `${b.verdict}${note ? ': ' + note : ''}`);
    return { ok: true };
  }));

  // ---------------------------------------------------------------------------- detector status: is it running, what is it doing, and why each host was scanned, skipped or could not be assessed
  const RANGE_DAYS = { '24h': 1, '7d': 7, '30d': 30 };
  const aiOn = () => String(process.env.AI_ENABLED ?? 'true').toLowerCase() !== 'false';
  const GW = () => (process.env.AI_GATEWAY_URL || 'http://ai:8090').replace(/\/$/, '');
  /** the AI service's live view of the detector and Ollama. Never throws. */
  async function runtimeOf() {
    if (!aiOn()) return { aiDisabled: true };
    try { const r = await fetch(GW() + '/v1/runtime', { headers: { 'X-Service-Token': process.env.AI_SERVICE_TOKEN || '' }, signal: AbortSignal.timeout(8000) }); if (!r.ok) return { unreachable: true }; return { runtime: await r.json() }; }
    catch { return { unreachable: true }; }
  }
  const missing = (e) => /UNKNOWN_TABLE|Code: 60\b/.test(String((e && e.message) || e));
  const soft = async (notes, label, fn, table) => { try { return await fn(); } catch (e) { console.error(`aidetect status: ${label}:`, String(e.message).slice(0, 200)); notes.push(missing(e) && table ? `${label}: the table siem.${table} does not exist yet (apply its migration).` : `${label} could not be read.`); return null; } };
  const ENV_NAMES = { interval_s: 'AI_DETECT_INTERVAL_SEC', window_min: 'AI_DETECT_WINDOW_MIN', baseline_days: 'AI_DETECT_BASELINE_DAYS', min_score_pct: 'AI_DETECT_MIN_SCORE_PCT', min_events: 'AI_DETECT_MIN_EVENTS', max_assets: 'AI_DETECT_MAX_ASSETS', max_per_scan: 'AI_DETECT_MAX_PER_SCAN', cooldown_s: 'AI_DETECT_COOLDOWN_SEC', min_history_hours: 'AI_DETECT_MIN_HISTORY_HOURS', min_history_events: 'AI_DETECT_MIN_HISTORY_EVENTS' };
  const isAdmin = (req) => !!(req.user && auth.can(req.user.role, 'admin'));

  app.get('/ai/detect/status', ...h('read', async (req) => {
    const range = RANGE_DAYS[req.query.range] ? req.query.range : '7d'; const days = RANGE_DAYS[range]; const now = Date.now(); const notes = []; const admin = isAdmin(req);
    const demo = req.query.demo === 'hide' ? ' HAVING max(synthetic) = 0' : req.query.demo === 'only' ? ' HAVING max(synthetic) = 1' : '';
    const rt = await runtimeOf(); const d = (rt.runtime && rt.runtime.detect) || {}; const cfg = ST.cfgOf(d.config); const p = { d: days, w: cfg.window_min, b: cfg.baseline_days };
    const [lastRun, lastFail, lastJudged, runsIn, scansIn, latest, findIn, hostRows, evRows] = await Promise.all([
      soft(notes, 'The detector run history', () => ch.query('SELECT toString(ts) AS started, toString(finished_ts) AS finished_ts, mode, model, outcome, candidates, scans, model_calls, findings, below_threshold, cold_start, deferred, model_errors, invalid_responses, deduplicated, error_kind, error, duration_ms FROM siem.ai_detect_runs ORDER BY ts DESC LIMIT 1').then((r) => r.map((x) => ({ ...x, ts: x.started }))), 'ai_detect_runs'),
      soft(notes, 'The last detector error', () => ch.query("SELECT toString(ts) AS started, outcome, error_kind, error FROM siem.ai_detect_runs WHERE outcome IN ('model_unavailable', 'error', 'partial') ORDER BY ts DESC LIMIT 1").then((r) => r.map((x) => ({ ...x, ts: x.started }))), 'ai_detect_runs'),
      soft(notes, 'The last judged window', () => ch.query("SELECT toString(max(ts)) AS at FROM siem.ai_detect_scans WHERE outcome IN ('suspicious', 'benign_likely', 'insufficient_evidence')")),
      soft(notes, 'The run history of this time range', () => ch.query('SELECT outcome, count() AS n FROM siem.ai_detect_runs WHERE ts >= now() - INTERVAL {d:UInt32} DAY GROUP BY outcome', p), 'ai_detect_runs'),
      soft(notes, 'The scan windows', () => ch.query('SELECT outcome, count() AS n, uniqExact(asset_id) AS hosts, countIf(cold_start = 1) AS cold FROM siem.ai_detect_scans WHERE ts >= now() - INTERVAL {d:UInt32} DAY GROUP BY outcome', p), 'ai_detect_scans'),
      soft(notes, 'The latest scan of each host', () => ch.query('SELECT asset_id, argMax(outcome, ts) AS outcome, toString(max(ts)) AS last_ts, argMax(anomaly_score, ts) AS anomaly_score, argMax(cold_start, ts) AS cold_start, argMax(error_kind, ts) AS error_kind, argMax(window_events, ts) AS window_events, count() AS windows FROM siem.ai_detect_scans WHERE ts >= now() - INTERVAL {d:UInt32} DAY GROUP BY asset_id LIMIT 5000', p).then((r) => r.map((x) => ({ ...x, ts: x.last_ts }))), 'ai_detect_scans'),
      soft(notes, 'The findings', () => ch.query(`SELECT f.asset_id AS asset_id, count() AS n, countIf(r.v_verdict != '') AS reviewed FROM siem.ai_findings AS f FINAL LEFT JOIN ${REVIEW} AS r ON r.finding_id = f.finding_id WHERE f.ts >= now() - INTERVAL {d:UInt32} DAY GROUP BY f.asset_id LIMIT 5000`, p), 'ai_findings'),
      soft(notes, 'The host list', () => ch.query(`SELECT asset_id, anyLast(hostname) AS hostname, max(synthetic) AS synthetic FROM siem.assets GROUP BY asset_id${demo} LIMIT 5000`)),
      soft(notes, "The hosts' recent events and history", () => ch.query('SELECT asset_id, countIf(ts >= now() - INTERVAL {w:UInt32} MINUTE) AS window, uniqExact(toStartOfHour(ts)) AS hours, count() AS events, toString(min(ts)) AS first, toString(max(ts)) AS last FROM siem.events WHERE ts >= now() - INTERVAL {b:UInt32} DAY GROUP BY asset_id LIMIT 5000', p))]);
    const run = lastRun && lastRun[0] || null; const failed = lastFail && lastFail[0] || null; const judged = lastJudged && lastJudged[0] && !String(lastJudged[0].at).startsWith('1970') ? M.iso(lastJudged[0].at) : '';
    const state = ST.detectorState({ aiEnabled: aiOn(), runtime: rt.runtime, gatewayUnreachable: !!rt.unreachable, lastRun: run, lastJudged: judged, now });
    const o = (rt.runtime && rt.runtime.ollama) || null; const detectorOn = !!(d.enabled) && state.state !== 'ai_disabled';
    const ev = new Map((evRows || []).map((r) => [r.asset_id, r])); const sc = new Map((latest || []).map((r) => [r.asset_id, r])); const fn = new Map((findIn || []).map((r) => [r.asset_id, r]));
    const hosts = (hostRows || []).map((hr) => ST.classifyHost(hr, { now, cfg, detectorOn, events: ev.get(hr.asset_id) || null, scan: sc.get(hr.asset_id) || null, findings: Number((fn.get(hr.asset_id) || {}).n || 0) }));
    const counts = ST.summarize(hosts); const unavailable = hostRows === null;
    const stateF = Object.prototype.hasOwnProperty.call(ST.HOST_STATES, req.query.state) ? req.query.state : ''; const q = String(req.query.q || '').trim().toLowerCase().slice(0, 80);
    const order = ['model_unavailable', 'analysis_failed', 'finding', 'not_selected', 'building_history', 'waiting', 'analysed', 'no_unusual', 'too_few_events', 'no_recent_events', 'stale_data', 'no_telemetry'];
    const shown = hosts.filter((x) => (!stateF || x.state === stateF) && (!q || `${x.hostname} ${x.asset_id}`.toLowerCase().includes(q))).sort((a, b) => order.indexOf(a.state) - order.indexOf(b.state) || a.hostname.localeCompare(b.hostname));
    const lim = Math.min(Math.max(parseInt(req.query.limit || '50', 10) || 50, 1), 200); const off = Math.max(parseInt(req.query.offset || '0', 10) || 0, 0);
    const wins = (scansIn || []).map((r) => ({ outcome: r.outcome, label: (ST.OUTCOMES[r.outcome] || [r.outcome])[0], meaning: (ST.OUTCOMES[r.outcome] || [])[2] || '', group: (ST.OUTCOMES[r.outcome] || [])[1] || 'unknown', n: Number(r.n), hosts: Number(r.hosts), cold: Number(r.cold) })).sort((a, b) => b.n - a.n);
    const findingsTotal = (findIn || []).reduce((a, r) => a + Number(r.n), 0); const reviewed = (findIn || []).reduce((a, r) => a + Number(r.reviewed), 0);
    const okRun = run && ['ok', 'idle', 'partial'].includes(run.outcome);
    const lastErr = failed || (run && run.error ? run : null);
    return {
      range, window: { from: new Date(now - days * 86400000).toISOString(), to: new Date(now).toISOString() }, generated: new Date(now).toISOString(), notes,
      detector: { ...state, mode: d.mode || (rt.runtime ? 'unknown' : null), enabled: !!d.enabled, shadow_note: 'In shadow mode every finding stays on this page. Findings are not alerts: they do not change any severity, status, queue, dashboard, notification, rule or response action. AI_DETECT_MODE=alerts (not the default) is the only setting that lets a finding become a separate, AI-labelled alert.',
        config: Object.fromEntries(Object.entries(ST.cfgOf(d.config)).map(([k, v]) => [k, { value: v, env: ENV_NAMES[k] || '' }])), config_from_service: !!d.config,
        model: { configured: (rt.runtime && rt.runtime.configured_model) || null, expected: 'qwen2.5:3b', reachable: o ? o.reachable : null, present: o && o.model ? !!o.model.present : null, installed: o ? (o.models_available || []).slice(0, 10) : [], circuit: o ? o.circuit : null, in_flight: o ? o.in_flight : null,
          endpoint: admin && o ? o.endpoint || '' : '', error: admin && o && o.error ? String(o.error).slice(0, 200) : '', last_ok: d.last_model_ok ? new Date(d.last_model_ok * 1000).toISOString() : '' },
        last_run: run ? { ts: M.iso(run.ts), finished: M.iso(run.finished_ts), outcome: run.outcome, candidates: Number(run.candidates), scans: Number(run.scans), model_calls: Number(run.model_calls), findings: Number(run.findings), below_threshold: Number(run.below_threshold), cold_start: Number(run.cold_start), deferred: Number(run.deferred), model_errors: Number(run.model_errors), invalid_responses: Number(run.invalid_responses), deduplicated: Number(run.deduplicated), duration_ms: Number(run.duration_ms), error_kind: run.error_kind } : null,
        last_successful_run: okRun ? M.iso(run.ts) : null, last_judged_at: judged || null, next_scan_expected: run ? new Date(Date.parse(M.iso(run.ts)) + cfg.interval_s * 1000).toISOString() : null,
        last_error: lastErr ? { at: M.iso(lastErr.ts), kind: lastErr.error_kind || '', text: ST.errorText(lastErr.error_kind || ''), detail: admin ? String(lastErr.error || '').slice(0, 300) : '' } : (d.last_error ? { at: d.last_error_ts ? new Date(d.last_error_ts * 1000).toISOString() : '', kind: '', text: 'See the AI service log.', detail: admin ? String(d.last_error).slice(0, 300) : '' } : null),
        runs_in_range: Object.fromEntries((runsIn || []).map((r) => [r.outcome, Number(r.n)])), history_available: lastRun !== null },
      coverage: { hosts: hostRows ? hostRows.length : null, hosts_scanned: (latest || []).length, windows_checked: wins.reduce((a, x) => a + x.n, 0), findings: findingsTotal, reviewed, counts, windows_by_outcome: wins, definitions: ST.DEFINITIONS, host_data_available: !unavailable, scan_data_available: latest !== null },
      hosts: shown.slice(off, off + lim), hosts_total: shown.length, limit: lim, offset: off, states: Object.fromEntries(Object.entries(ST.HOST_STATES).map(([k, v]) => [k, { label: v[0], tone: v[1], definition: v[2] }])),
      what_it_compares: { summary: `Every ${Math.round(cfg.interval_s / 60)} minutes the detector takes each host's events from the last ${cfg.window_min} minutes and compares them with the same host's previous ${cfg.baseline_days} days.`,
        signals: ['Event volume per hour compared with the host\'s own normal rate', 'Message patterns never seen on this host before', 'Source addresses never seen on this host before', 'Users and processes never seen on this host before', 'An unusual hour of the day for this host'],
        steps: [`A statistical score from 0 to 1 is computed. Windows below ${cfg.min_score_pct}% are recorded and not sent to the model.`, `Only the top ${cfg.max_per_scan} windows per scan go to the local model; it says suspicious, benign or not enough evidence.`, 'Its reply is validated: every finding must cite evidence that was actually supplied, and claims the evidence cannot support are removed.', 'A finding is stored for an analyst to review.'],
        meaning: 'A finding means "this host did something unusual compared with its own history, and a model thinks it fits a pattern worth a look". It is a hypothesis for a person to check. It is not a verdict, not a detected attack and not proof of intent.' } };
  }));

  app.get('/ai/detect/scans', ...h('read', async (req) => {
    const range = RANGE_DAYS[req.query.range] ? req.query.range : '7d'; const c = ['s.ts >= now() - INTERVAL {d:UInt32} DAY']; const p = { d: RANGE_DAYS[range] };
    if (Object.prototype.hasOwnProperty.call(ST.OUTCOMES, req.query.outcome)) { p.o = req.query.outcome; c.push('s.outcome = {o:String}'); }
    if (req.query.asset) { p.a = String(req.query.asset).slice(0, 120); c.push('s.asset_id = {a:String}'); }
    if (req.query.demo === 'hide') c.push('s.synthetic = 0'); else if (req.query.demo === 'only') c.push('s.synthetic = 1');
    const lim = Math.min(Math.max(parseInt(req.query.limit || '50', 10) || 50, 1), 200); const off = Math.max(parseInt(req.query.offset || '0', 10) || 0, 0); const where = c.join(' AND ');
    const [rows, tot] = await Promise.all([
      ch.query(`SELECT s.scan_id AS scan_id, toString(s.ts) AS scanned_at, s.asset_id AS asset_id, a.hostname AS hostname, toString(s.window_start) AS window_start, toString(s.window_end) AS window_end, s.window_events AS window_events, round(s.anomaly_score, 3) AS anomaly_score, s.cold_start AS cold_start, s.outcome AS outcome, s.findings AS findings, s.error_kind AS error_kind, s.model AS model, s.duration_ms AS duration_ms
        FROM siem.ai_detect_scans AS s LEFT JOIN (SELECT asset_id, anyLast(hostname) AS hostname FROM siem.assets GROUP BY asset_id) AS a ON a.asset_id = s.asset_id WHERE ${where} ORDER BY s.ts DESC LIMIT ${lim} OFFSET ${off}`, p),
      ch.query(`SELECT count() AS n FROM siem.ai_detect_scans AS s WHERE ${where}`, p)]);
    return { range, total: Number(tot[0].n), limit: lim, offset: off, outcomes: Object.fromEntries(Object.entries(ST.OUTCOMES).map(([k, v]) => [k, { label: v[0], group: v[1], meaning: v[2] }])),
      rows: rows.map((r) => ({ ...r, ts: M.iso(r.scanned_at), window_start: M.iso(r.window_start), window_end: M.iso(r.window_end), hostname: r.hostname || r.asset_id, cold_start: Number(r.cold_start), window_events: Number(r.window_events), findings: Number(r.findings), outcome_label: (ST.OUTCOMES[r.outcome] || [r.outcome])[0], error_text: ST.errorText(r.error_kind) })) };
  }));

  // Evaluation: false positives from analyst verdicts; agreement with the rule-based detections as a PROXY for missed detections.
  app.get('/ai/detect/metrics', ...h('read', async (req) => {
    const days = Math.min(Math.max(parseInt(req.query.days || '30', 10) || 30, 1), 180); const p = { d: days };
    const demo = req.query.demo === 'hide' ? ' AND synthetic = 0' : req.query.demo === 'only' ? ' AND synthetic = 1' : '';
    const [fs, scans, highAlerts, wins, decisions, aiAlerts] = await Promise.all([
      ch.query(`SELECT f.finding_id AS id, f.risk_band AS band, f.category AS category, f.asset_id AS asset_id, f.window_start AS ws, f.window_end AS we, length(f.rule_alert_ids) AS rule_alerts, r.v_verdict AS verdict, r.v_by AS reviewer
        FROM siem.ai_findings AS f FINAL LEFT JOIN ${REVIEW} AS r ON r.finding_id = f.finding_id WHERE f.ts >= now() - INTERVAL {d:UInt32} DAY${demo.replace('synthetic', 'f.synthetic')} LIMIT 20000`, p),
      ch.query(`SELECT outcome, count() AS n, uniqExact(asset_id) AS hosts, round(avg(anomaly_score), 3) AS avg_score, round(avg(duration_ms)) AS avg_ms, countIf(cold_start = 1) AS cold FROM siem.ai_detect_scans WHERE ts >= now() - INTERVAL {d:UInt32} DAY${demo} GROUP BY outcome`, p),
      ch.query(`SELECT asset_id, ts FROM siem.alerts WHERE ts >= now() - INTERVAL {d:UInt32} DAY AND level >= 10${demo} ORDER BY ts DESC LIMIT 20000`, p),
      ch.query(`SELECT asset_id, window_start AS ws, window_end AS we, outcome, anomaly_score FROM siem.ai_detect_scans WHERE ts >= now() - INTERVAL {d:UInt32} DAY${demo} AND outcome != 'model_error' LIMIT 50000`, p),
      // what the alert policy did with each finding: alerted, would_alert (shadow: the alert that WOULD have been raised) or why there is none
      ch.query(`SELECT decision, mode, count() AS n FROM siem.ai_alert_log WHERE ts >= now() - INTERVAL {d:UInt32} DAY${demo} GROUP BY decision, mode`, p),
      // AI-generated alerts and what analysts did with them (triage status is a second source of false-positive evidence)
      ch.query(`SELECT a.level AS lvl, coalesce(nullIf(s.st, ''), 'new') AS tstatus, count() AS n FROM siem.alerts AS a
        LEFT JOIN (SELECT alert_id, argMax(status, updated_ts) AS st FROM siem.alert_status GROUP BY alert_id) AS s ON a.alert_id = s.alert_id
        WHERE a.source = 'ai-detector' AND a.ts >= now() - INTERVAL {d:UInt32} DAY${demo.replace('synthetic', 'a.synthetic')} GROUP BY lvl, tstatus`, p)]);
    const tally = (rows, key) => { const m = {}; for (const r of rows) { const k = r[key] || 'unknown'; (m[k] ||= { findings: 0, tp: 0, fp: 0, needs_info: 0, pending: 0 }); const x = m[k]; x.findings++; if (r.verdict === 'true_positive') x.tp++; else if (r.verdict === 'false_positive') x.fp++; else if (r.verdict === 'needs_info') x.needs_info++; else x.pending++; } return Object.fromEntries(Object.entries(m).map(([k, v]) => [k, { ...v, ...prec(v.tp, v.fp) }])); };
    const tp = fs.filter((r) => r.verdict === 'true_positive').length; const fp = fs.filter((r) => r.verdict === 'false_positive').length;
    const reviewed = fs.filter((r) => r.verdict).length;
    const aiOnly = fs.filter((r) => Number(r.rule_alerts) === 0); const corroborated = fs.filter((r) => Number(r.rule_alerts) > 0);
    const T = (s) => new Date(String(s).replace(' ', 'T') + 'Z').getTime();
    // Rule-detected high-severity activity: did the AI stage flag it, look at it and decide no, or never look at it?
    const byAsset = (rows, f) => { const m = {}; for (const r of rows) (m[r.asset_id] ||= []).push(f(r)); return m; };
    const fw = byAsset(fs, (r) => [T(r.ws), T(r.we)]); const sw = byAsset(wins, (r) => [T(r.ws), T(r.we), r.outcome, Number(r.anomaly_score)]);
    const hit = (list, t) => (list || []).find((w) => w[0] - 60000 <= t && t <= w[1] + 60000);
    const cmp = { rule_high_alerts: highAlerts.length, flagged_by_ai_finding: 0, scanned_no_finding: 0, not_scanned: 0, scanned_outcomes: {} };
    for (const a of highAlerts) {
      const t = T(a.ts);
      if (hit(fw[a.asset_id], t)) cmp.flagged_by_ai_finding++;
      else { const s = hit(sw[a.asset_id], t); if (s) { cmp.scanned_no_finding++; cmp.scanned_outcomes[s[2]] = (cmp.scanned_outcomes[s[2]] || 0) + 1; } else cmp.not_scanned++; }
    }
    const looked = cmp.flagged_by_ai_finding + cmp.scanned_no_finding;
    cmp.agreement_when_scanned = looked ? Math.round((cmp.flagged_by_ai_finding / looked) * 1000) / 1000 : null;
    cmp.note = 'This measures agreement with the rules, NOT recall: it is the share of high-severity rule alerts, on hosts the detector scanned, that the detector also flagged. The rules decide which activity is called high-severity, and they can be wrong or silent. True recall needs labelled attacks (seeded or red-team tests), which this page does not have.';
    return { days,
      findings: { total: fs.length, reviewed, pending: fs.length - reviewed, needs_info: fs.filter((r) => r.verdict === 'needs_info').length, review_coverage: fs.length ? Math.round((reviewed / fs.length) * 1000) / 1000 : null },
      precision: { ...prec(tp, fp), note: 'precision = true_positive / (true_positive + false_positive) among findings an analyst has reviewed; needs_info and unreviewed findings are excluded. ci95 is a Wilson interval: with few reviews it is wide.',
                   false_positive_share: tp + fp ? Math.round((fp / (tp + fp)) * 1000) / 1000 : null },
      by_band: tally(fs, 'band'), by_category: tally(fs, 'category'),
      rule_overlap: { corroborated_by_rules: corroborated.length, ai_only: aiOnly.length, ai_only_precision: prec(aiOnly.filter((r) => r.verdict === 'true_positive').length, aiOnly.filter((r) => r.verdict === 'false_positive').length) },
      rules_comparison: cmp,
      alert_policy: { decisions: decisions.map((r) => ({ decision: r.decision, mode: r.mode, n: Number(r.n) })),
        note: 'would_alert counts findings that passed every gate while AI_DETECT_MODE=shadow: the alerts alerts-mode would have raised. Other decisions say why a finding did not become an alert.' },
      ai_alerts: (() => { const by = {}, lv = {}; let total = 0; for (const r of aiAlerts) { const n = Number(r.n); total += n; by[r.tstatus] = (by[r.tstatus] || 0) + n; lv[r.lvl] = (lv[r.lvl] || 0) + n; }
        const fpA = by.false_positive || 0; const engaged = (by.investigating || 0) + (by.escalated || 0) + (by.resolved || 0);
        return { total, by_level: lv, by_triage_status: by, triage_precision: { ...prec(engaged, fpA), note: 'engaged = analyst set investigating, escalated or resolved; false_positive = analyst said false positive. Untriaged alerts are excluded. A proxy: investigating is not confirmation.' } }; })(),
      scans: scans.map((s) => ({ outcome: s.outcome, label: (ST.OUTCOMES[s.outcome] || [s.outcome])[0], meaning: (ST.OUTCOMES[s.outcome] || [])[2] || '', group: (ST.OUTCOMES[s.outcome] || [])[1] || 'unknown', n: Number(s.n), hosts: Number(s.hosts), avg_score: Number(s.avg_score), avg_ms: Number(s.avg_ms), cold_start: Number(s.cold) })),
      windows_checked: scans.reduce((a, s) => a + Number(s.n), 0), definitions: ST.DEFINITIONS,
      // the sample behind every quality figure, so a percentage is never shown without its n
      reviews: { reviewed, true_positive: tp, false_positive: fp, needs_info: fs.filter((r) => r.verdict === 'needs_info').length, reviewers: new Set(fs.filter((r) => r.verdict).map((r) => r.reviewer)).size, min_for_precision: MIN_REVIEWED_FOR_PRECISION,
        meaningful: tp + fp >= MIN_REVIEWED_FOR_PRECISION, note: `Precision uses only true-positive and false-positive verdicts (${tp + fp} so far). Below ${MIN_REVIEWED_FOR_PRECISION} such reviews a percentage is not shown, because the interval around it is too wide to mean anything.` },
      caveats: ['Findings are reviewed by people who also see the rule alerts; reviewer bias is possible.', 'Windows with a short history (cold start) are scored down and may hide real activity.',
                'Precision is only meaningful once enough findings have been reviewed (see ci95).'] };
  }));
};
