'use strict';
// UEBA (docs/ueba.md): findings, entities, coverage and the analysts' side of the workflow. The detections themselves run in the ai service; this file READS what they stored and
// WRITES only what an analyst decides: lifecycle / assignment (siem.ueba_finding_status), verdicts (siem.ueba_feedback) and expiring "this is expected" suppressions
// (siem.ueba_suppressions). It never writes a finding, a baseline or an alert, and nothing here acts on any system. Permissions are the existing roles:
//   read     everything below that is a GET            triage    change status / assignee            feedback   verdicts and suppressions
const fmt = require('../eventfmt');
const fs = require('fs'); const path = require('path');
const ch = require('../ch');
const audit = require('../audit');
const { timeRange } = require('../filters');

const CATALOG = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'ueba_catalog.json'), 'utf8'));
const DETECTIONS = CATALOG.detections.map((d) => d.id);
const STATUSES = ['new', 'investigating', 'escalated', 'false_positive', 'resolved', 'expected'];
const SETTABLE = ['new', 'investigating', 'resolved'];            // the rest are set by a verdict, so the reason is always recorded
const VERDICTS = ['expected_activity', 'false_positive', 'escalate', 'needs_info'];
const SEVERITIES = ['low', 'medium', 'high'];
const CONFIDENCES = ['low', 'medium', 'high'];
const SUPPRESS_DEFAULT = Math.max(1, parseInt(process.env.UEBA_SUPPRESS_DAYS || '30', 10) || 30);
const SUPPRESS_MAX = Math.max(SUPPRESS_DEFAULT, parseInt(process.env.UEBA_SUPPRESS_MAX_DAYS || '90', 10) || 90);
const SUPPRESS_WHOLE_MAX = 14;                                     // suppressing a whole detection for an entity hides real attacks too: keep it short
const STALE_RUN_MIN = Math.max(5, parseInt(process.env.UEBA_STALE_RUN_MIN || '30', 10) || 30);
const GW = (process.env.AI_GATEWAY_URL || 'http://ai:8090').replace(/\/$/, '');
const TOKEN = process.env.AI_SERVICE_TOKEN || '';

const LABEL = 'UEBA finding for analyst review: this entity\'s behaviour differs from its own recent history. It is a statistical observation, not a rule match, not evidence of compromise and not a statement about intent. '
  + 'Nothing here changes any system. (With UEBA_MODE=alerts a finding that passes the policy gates also produces one separate alert labelled UEBA.)';
const J = (v, d) => { try { return v ? JSON.parse(v) : d; } catch { return d; } };
const STATUS_SQL = '(SELECT finding_id, argMax(status, updated_ts) AS st, argMax(assignee, updated_ts) AS assignee, argMax(note, updated_ts) AS st_note, argMax(updated_by, updated_ts) AS st_by, max(updated_ts) AS st_ts FROM siem.ueba_finding_status GROUP BY finding_id)';
const FB_SQL = '(SELECT finding_id, argMax(verdict, created_ts) AS verdict, count() AS fb_n FROM siem.ueba_feedback GROUP BY finding_id)';
const wilson = (k, n) => { if (!n) return null; const z = 1.96, p = k / n, d = 1 + (z * z) / n; const c = (p + (z * z) / (2 * n)) / d; const m = (z * Math.sqrt((p * (1 - p)) / n + (z * z) / (4 * n * n))) / d; return [Math.max(0, c - m), Math.min(1, c + m)].map((x) => Math.round(x * 1000) / 1000); };
const clean = (v, n = 200) => (typeof v === 'string' ? v.trim().slice(0, n) : '');

let covCache = null;                                              // the coverage scan reads a week of events: cache it briefly, never per request
const COV_TTL_MS = 5 * 60 * 1000;

module.exports = (app, h) => {
  // ---- findings list: filters for entity, detection, severity, confidence, status, assignee, asset, time
  function listWhere(req) {
    const c = ['1']; const p = {}; const t = timeRange(req);
    c.push('f.ts >= {t_from:DateTime64(3)} AND f.ts <= {t_to:DateTime64(3)}'); Object.assign(p, t.params);
    const q = req.query;
    if (q.detection) { if (!DETECTIONS.includes(q.detection)) return { error: `detection must be one of ${DETECTIONS.join(', ')}` }; p.det = q.detection; c.push('f.detection = {det:String}'); }
    if (q.severity) { if (!SEVERITIES.includes(q.severity)) return { error: `severity must be one of ${SEVERITIES.join(', ')}` }; p.sev = q.severity; c.push('f.severity = {sev:String}'); }
    if (q.confidence) { if (!CONFIDENCES.includes(q.confidence)) return { error: `confidence must be one of ${CONFIDENCES.join(', ')}` }; p.conf = q.confidence; c.push('f.confidence = {conf:String}'); }
    if (q.status) { if (!STATUSES.includes(q.status)) return { error: `status must be one of ${STATUSES.join(', ')}` }; p.st = q.status; c.push("if(s.st = '', 'new', s.st) = {st:String}"); }
    if (q.assignee) { p.as = clean(q.assignee, 80); c.push('s.assignee = {as:String}'); }
    if (q.entity) { p.ent = clean(q.entity, 200); c.push('positionCaseInsensitive(f.entity_id, {ent:String}) > 0'); }
    if (q.asset) { p.asset = clean(q.asset, 120); c.push('f.asset_id = {asset:String}'); }
    if (q.demo === 'hide') c.push('f.synthetic = 0'); else if (q.demo === 'only') c.push('f.synthetic = 1');
    return { where: c.join(' AND '), params: p, range: t };
  }
  const FROM = `siem.ueba_findings AS f FINAL LEFT JOIN ${STATUS_SQL} AS s ON s.finding_id = f.finding_id LEFT JOIN ${FB_SQL} AS b ON b.finding_id = f.finding_id`;

  app.get('/ueba/findings', ...h('read', async (req) => {
    const w = listWhere(req); if (w.error) return { __status: 400, error: w.error };
    const lim = Math.min(Math.max(parseInt(req.query.limit || '50', 10) || 50, 1), 200); const off = Math.max(parseInt(req.query.offset || '0', 10) || 0, 0);
    const order = req.query.sort === 'time' ? 'f.ts DESC' : 'f.score DESC, f.ts DESC';
    const [rows, tot] = await Promise.all([
      ch.query(`SELECT f.finding_id AS finding_id, f.ts AS ts, f.first_seen AS first_seen, f.detection AS detection, f.entity_id AS entity_id, f.entity_type AS entity_type, f.user AS user, f.asset_id AS asset_id,
          f.hostname AS hostname, f.window_start AS window_start, f.window_end AS window_end, f.score AS score, f.severity AS severity, f.confidence AS confidence, f.title AS title, f.mode AS mode,
          f.alert_state AS alert_state, f.alert_id AS alert_id, f.synthetic AS synthetic, if(s.st = '', 'new', s.st) AS status, s.assignee AS assignee, b.verdict AS verdict
        FROM ${FROM} WHERE ${w.where} ORDER BY ${order} LIMIT ${lim} OFFSET ${off}`, w.params),
      ch.query(`SELECT count() AS n FROM ${FROM} WHERE ${w.where}`, w.params)]);
    return { label: LABEL, total: Number(tot[0].n), limit: lim, offset: off, range: { from: w.range.from, to: w.range.to }, rows };
  }));

  // ---- one finding: everything the analyst needs to judge it, and the source events
  app.get('/ueba/findings/:id', ...h('read', async (req) => {
    const f = (await ch.query(`SELECT f.*, if(s.st = '', 'new', s.st) AS status, s.assignee AS assignee, s.st_note AS status_note, s.st_by AS status_by, s.st_ts AS status_ts, b.verdict AS verdict
      FROM ${FROM} WHERE f.finding_id = {id:String} LIMIT 1`, { id: req.params.id }))[0];
    if (!f) return { __status: 404, error: 'finding not found' };
    const observed = J(f.observed, {}), baseline = J(f.baseline, {}), components = J(f.components, []);
    const ids = (f.evidence_ids || []).slice(0, 20);
    let evidence = [];
    if (ids.length && f.evidence_kind === 'events') {
      evidence = await ch.query(`SELECT event_id, ts, family, severity, rule_id, rule_description, user, src_ip, process, substringUTF8(message, 1, 300) AS message, ${fmt.helperSelect('events')} FROM siem.events
        WHERE asset_id = {a:String} AND event_id IN {ids:Array(String)} AND ts BETWEEN {ws:DateTime64(3)} - INTERVAL 1 HOUR AND {we:DateTime64(3)} + INTERVAL 1 HOUR ORDER BY ts`, { a: f.asset_id, ids, ws: f.window_start, we: f.window_end });
    } else if (ids.length && f.evidence_kind === 'process_snapshot') {
      // process name, path, user and time only: the command line is never read here (it can contain secrets)
      evidence = await ch.query(`SELECT snapshot_id, ts, name, exe, user FROM siem.processes WHERE asset_id = {a:String} AND snapshot_id IN {ids:Array(String)} AND name = {n:String} ORDER BY ts LIMIT 20`,
        { a: f.asset_id, ids, n: String(observed.process || '') });
    }
    if (f.evidence_kind === 'events') evidence = fmt.attachReadable(evidence);
    const [feedback, history, sups, alert] = await Promise.all([
      ch.query('SELECT verdict, note, created_by, created_ts FROM siem.ueba_feedback WHERE finding_id = {id:String} ORDER BY created_ts DESC LIMIT 20', { id: f.finding_id }),
      ch.query('SELECT status, assignee, note, updated_by, updated_ts FROM siem.ueba_finding_status WHERE finding_id = {id:String} ORDER BY updated_ts DESC LIMIT 30', { id: f.finding_id }),
      ch.query('SELECT suppression_id, match_key, note, created_by, created_ts, expires_ts FROM siem.ueba_suppressions FINAL WHERE detection = {d:String} AND entity_id = {e:String} AND removed = 0 AND expires_ts > now64(3)', { d: f.detection, e: f.entity_id }),
      f.alert_id ? ch.query('SELECT alert_id, ts, level, description FROM siem.alerts WHERE alert_id = {id:String} LIMIT 1', { id: f.alert_id }) : []]);
    const { observed: _o, baseline: _b, components: _c, ...flat } = f;
    // a ready-made Threat Hunting search for the same entity and window (the page opens it; nothing is run here)
    const groups = { failed_login_burst: 'authentication_failed', privilege_activity_spike: 'sudo', new_login_source: 'authentication_success', unusual_login_hour: 'authentication_success' }[f.detection];
    const hunt = f.entity_type === 'user' ? { index: 'events', q: `user:"${f.user}"${groups ? ` and rule_groups:${groups}` : ''}`, asset: f.asset_id, from: new Date(Date.parse(f.window_start.replace(' ', 'T') + 'Z') - 3600e3).toISOString(), to: new Date(Date.parse(f.window_end.replace(' ', 'T') + 'Z') + 3600e3).toISOString() }
      : { index: 'events', q: 'family:"inventory.process"', asset: f.asset_id, from: new Date(Date.parse(f.window_start.replace(' ', 'T') + 'Z') - 3600e3).toISOString(), to: new Date(Date.parse(f.window_end.replace(' ', 'T') + 'Z') + 3600e3).toISOString() };
    return { label: LABEL, finding: { ...flat, observed, baseline, components }, evidence, feedback, history, suppressions: sups, alert: alert[0] || null, hunt, statuses: STATUSES, verdicts: VERDICTS,
      limits: { suppress_default_days: SUPPRESS_DEFAULT, suppress_max_days: SUPPRESS_MAX, suppress_whole_detection_max_days: SUPPRESS_WHOLE_MAX } };
  }));

  async function load(id) {
    return (await ch.query('SELECT finding_id, detection, entity_id, asset_id, user, alert_id, observed FROM siem.ueba_findings FINAL WHERE finding_id = {id:String} LIMIT 1', { id }))[0];
  }
  const writeStatus = async (req, f, status, assignee, note) => {
    const now = ch.ts(new Date());
    await ch.insert('ueba_finding_status', [{ finding_id: f.finding_id, status, assignee: clean(assignee, 80), note: clean(note, 1000), updated_by: req.user.name, updated_ts: now }]);
    // one lifecycle: when the finding also produced an alert, the alert's status follows, so the alert queue and this page never disagree
    if (f.alert_id) { const m = { new: 'new', investigating: 'investigating', resolved: 'resolved', escalated: 'escalated', false_positive: 'false_positive', expected: 'resolved' }[status];
      await ch.insert('alert_status', [{ alert_id: f.alert_id, status: m, assignee: clean(assignee, 80), note: clean(`UEBA: ${status}${note ? ' - ' + note : ''}`, 1000), updated_by: req.user.name, updated_ts: now }]); }
  };

  app.post('/ueba/findings/:id/status', ...h('triage', async (req) => {
    const b = req.body || {};
    if (!SETTABLE.includes(b.status)) return { __status: 400, error: `status must be one of ${SETTABLE.join(', ')} (escalated, false_positive and expected are set by a verdict, so the reason is recorded)` };
    const f = await load(req.params.id); if (!f) return { __status: 404, error: 'finding not found' };
    let assignee = b.assignee;
    if (assignee === undefined) assignee = ((await ch.query('SELECT argMax(assignee, updated_ts) AS a FROM siem.ueba_finding_status WHERE finding_id = {id:String}', { id: f.finding_id }))[0] || {}).a || '';
    await writeStatus(req, f, b.status, assignee, b.note);
    audit.log(req, 'ueba.finding.status', f.finding_id, `${b.status}${assignee ? ' assignee=' + clean(assignee, 80) : ''}`);
    return { ok: true };
  }));

  // ---- analyst feedback. Documented, auditable effects: expected_activity -> an expiring suppression of exactly what was declared expected; escalate -> status 'escalated' (and, only in
  // UEBA_MODE=alerts, the ai service raises the alert on its next pass); false_positive -> recorded and counted in the evaluation, it changes no threshold; needs_info -> a note.
  app.post('/ueba/findings/:id/feedback', ...h('feedback', async (req) => {
    const b = req.body || {};
    if (!VERDICTS.includes(b.verdict)) return { __status: 400, error: `verdict must be one of ${VERDICTS.join(', ')}` };
    const note = clean(b.note, 500);
    if (['expected_activity', 'false_positive'].includes(b.verdict) && note.length < 5) return { __status: 400, error: 'say briefly why (at least 5 characters): it is recorded with your name and is what makes this auditable' };
    const f = await load(req.params.id); if (!f) return { __status: 404, error: 'finding not found' };
    const now = ch.ts(new Date()); const fb = { feedback_id: 'fb-' + require('crypto').randomBytes(8).toString('hex'), finding_id: f.finding_id, detection: f.detection, verdict: b.verdict, note, created_by: req.user.name, created_ts: now };
    let suppression = null;
    if (b.verdict === 'expected_activity') {
      const obs = J(f.observed, {}); const specific = f.detection === 'new_login_source' ? (obs.subnet || obs.src_ip) : f.detection === 'rare_process' ? obs.process : '';
      const key = specific || '*'; const whole = key === '*';
      const days = Math.floor(Number(b.days || (whole ? Math.min(SUPPRESS_DEFAULT, SUPPRESS_WHOLE_MAX) : SUPPRESS_DEFAULT)));
      const max = whole ? SUPPRESS_WHOLE_MAX : SUPPRESS_MAX;
      if (!(days >= 1 && days <= max)) return { __status: 400, error: `days must be between 1 and ${max}${whole ? ' (this declares ALL activity of this kind expected for this entity, so it is kept short)' : ''}` };
      const sid = 'sp-' + require('crypto').randomBytes(8).toString('hex');
      suppression = { suppression_id: sid, detection: f.detection, entity_id: f.entity_id, match_key: key, finding_id: f.finding_id, note, created_by: req.user.name, created_ts: now, expires_ts: ch.ts(new Date(Date.now() + days * 86400e3)), removed: 0, updated_ts: now };
      await ch.insert('ueba_suppressions', [suppression]);
    }
    await ch.insert('ueba_feedback', [fb]);
    const status = { expected_activity: 'expected', false_positive: 'false_positive', escalate: 'escalated', needs_info: null }[b.verdict];
    if (status) await writeStatus(req, f, status, undefined === b.assignee ? '' : b.assignee, note || b.verdict);
    audit.log(req, 'ueba.finding.feedback', f.finding_id, `${b.verdict}${note ? ': ' + note : ''}${suppression ? ` (suppression ${suppression.match_key} until ${suppression.expires_ts})` : ''}`);
    return { ok: true, suppression: suppression ? { id: suppression.suppression_id, match_key: suppression.match_key, expires: suppression.expires_ts } : null };
  }));

  app.get('/ueba/suppressions', ...h('read', async (req) => {
    const rows = await ch.query(`SELECT suppression_id, detection, entity_id, match_key, finding_id, note, created_by, created_ts, expires_ts, removed, expires_ts > now64(3) AND removed = 0 AS active
      FROM siem.ueba_suppressions FINAL ORDER BY created_ts DESC LIMIT 200`);
    return { rows: rows.map((r) => ({ ...r, active: Number(r.active) === 1 })) };
  }));
  app.post('/ueba/suppressions/:id/remove', ...h('feedback', async (req) => {
    const s = (await ch.query('SELECT * FROM siem.ueba_suppressions FINAL WHERE suppression_id = {id:String} LIMIT 1', { id: req.params.id }))[0];
    if (!s) return { __status: 404, error: 'suppression not found' };
    await ch.insert('ueba_suppressions', [{ suppression_id: s.suppression_id, detection: s.detection, entity_id: s.entity_id, match_key: s.match_key, finding_id: s.finding_id, note: s.note, created_by: s.created_by, created_ts: s.created_ts, expires_ts: s.expires_ts, removed: 1, updated_ts: ch.ts(new Date()) }]);
    audit.log(req, 'ueba.suppression.remove', s.suppression_id, `${s.detection} ${s.entity_id} ${s.match_key}`);
    return { ok: true };
  }));

  // ---- entities: what is known about each entity's baseline. There is deliberately NO "normal" label: an entity is either understood well enough to judge (quality sufficient) or not.
  app.get('/ueba/entities', ...h('read', async (req) => {
    const c = ['1']; const p = {}; const q = req.query;
    if (q.detection) { if (!DETECTIONS.includes(q.detection)) return { __status: 400, error: `detection must be one of ${DETECTIONS.join(', ')}` }; p.det = q.detection; c.push('detection = {det:String}'); }
    if (q.quality) { if (!['sufficient', 'cold_start', 'low_volume', 'unpredictable', 'no_telemetry'].includes(q.quality)) return { __status: 400, error: 'unknown quality' }; p.ql = q.quality; c.push('quality = {ql:String}'); }
    if (q.entity) { p.ent = clean(q.entity, 200); c.push('positionCaseInsensitive(entity_id, {ent:String}) > 0'); }
    const lim = Math.min(Math.max(parseInt(q.limit || '50', 10) || 50, 1), 200); const off = Math.max(parseInt(q.offset || '0', 10) || 0, 0); const where = c.join(' AND ');
    const [rows, tot, qc] = await Promise.all([
      ch.query(`SELECT detection, entity_id, entity_type, asset_id, user, samples, events, active_days, window_days, quality, computed_at, window_start, window_end FROM siem.ueba_baselines FINAL WHERE ${where}
        ORDER BY quality = 'sufficient' DESC, samples DESC LIMIT ${lim} OFFSET ${off}`, p),
      ch.query(`SELECT count() AS n FROM siem.ueba_baselines FINAL WHERE ${where}`, p),
      ch.query(`SELECT quality, count() AS n FROM siem.ueba_baselines FINAL WHERE ${where} GROUP BY quality`, p)]);
    return { total: Number(tot[0].n), limit: lim, offset: off, quality: Object.fromEntries(qc.map((r) => [r.quality, Number(r.n)])), rows,
      note: 'An entity is either understood well enough to judge (sufficient) or not. There is no "normal" label: absence of a finding is not a statement that nothing happened.' };
  }));

  // ---- overview: per detection, is it running, how fresh is its data, how many entities could it actually judge
  app.get('/ueba/overview', ...h('read', async () => {
    const [runs, bl, fnd, fb] = await Promise.all([
      // `max(ts) AS ts` made the WHERE below read the aggregate (ILLEGAL_AGGREGATION on a real ClickHouse): aggregate under another name, expose it as `ts` outside
      ch.query(`SELECT detection, kind, status, last_ts AS ts, candidates, evaluated, insufficient, suppressed, findings, telemetry_stale, data_through, error, detail FROM (
        SELECT detection, kind, argMax(status, ts) AS status, max(ts) AS last_ts, argMax(candidates, ts) AS candidates, argMax(evaluated, ts) AS evaluated, argMax(insufficient, ts) AS insufficient, argMax(suppressed, ts) AS suppressed,
        argMax(findings, ts) AS findings, argMax(telemetry_stale, ts) AS telemetry_stale, argMax(data_through, ts) AS data_through, argMax(error, ts) AS error, argMax(detail, ts) AS detail
        FROM siem.ueba_runs WHERE ts > now64(3) - INTERVAL 3 DAY GROUP BY detection, kind)`),
      ch.query('SELECT detection, quality, count() AS n, max(computed_at) AS computed_at FROM siem.ueba_baselines FINAL GROUP BY detection, quality'),
      ch.query(`SELECT f.detection AS detection, f.severity AS severity, count() AS n FROM siem.ueba_findings AS f FINAL LEFT JOIN ${STATUS_SQL} AS s ON s.finding_id = f.finding_id
        WHERE f.ts > now64(3) - INTERVAL 7 DAY AND if(s.st = '', 'new', s.st) IN ('new', 'investigating') GROUP BY detection, severity`),
      ch.query('SELECT detection, verdict, count() AS n FROM siem.ueba_feedback GROUP BY detection, verdict')]);
    let worker = null;
    try { const r = await fetch(GW + '/v1/runtime', { headers: { 'X-Service-Token': TOKEN }, signal: AbortSignal.timeout(4000) }); const j = await r.json(); worker = { ueba: j.ueba || null, limits: j.limits ? Object.fromEntries(Object.entries(j.limits).filter(([k]) => k.startsWith('ueba_'))) : null }; } catch { worker = null; }
    const nowMs = Date.now(); const ms = (t) => { const x = Date.parse(String(t).replace(' ', 'T') + 'Z'); return Number.isFinite(x) && x > 31536000000 ? x : null; };
    const detections = CATALOG.detections.map((d) => {
      const det = runs.find((r) => r.detection === d.id && r.kind === 'detect'), base = runs.find((r) => r.detection === d.id && r.kind === 'baseline');
      const age = det ? Math.round((nowMs - ms(det.ts)) / 60000) : null;
      let state = 'never_run';
      if (det) state = det.status === 'error' ? 'error' : det.status === 'skipped_locked' ? 'locked' : age > STALE_RUN_MIN ? 'stale' : Number(det.evaluated) === 0 && Number(det.insufficient) > 0 ? 'insufficient_data' : 'current';
      const qual = Object.fromEntries(bl.filter((r) => r.detection === d.id).map((r) => [r.quality, Number(r.n)]));
      const mine = fb.filter((r) => r.detection === d.id); const cnt = (v) => Number((mine.find((r) => r.verdict === v) || {}).n || 0);
      const fp = cnt('false_positive'), esc = cnt('escalate');
      return { id: d.id, title: d.title, entity: d.entity, state, last_run: det ? { ts: det.ts, age_min: age, status: det.status, candidates: Number(det.candidates), evaluated: Number(det.evaluated), insufficient: Number(det.insufficient), suppressed: Number(det.suppressed),
        findings: Number(det.findings), telemetry_stale: Number(det.telemetry_stale), data_through: det.data_through, error: det.error || null } : null,
        baseline: { last_run: base ? { ts: base.ts, status: base.status, error: base.error || null } : null, quality: qual, entities: Object.values(qual).reduce((a, b) => a + b, 0), judgeable: qual.sufficient || 0 },
        open_findings: fnd.filter((r) => r.detection === d.id).reduce((m, r) => ({ ...m, [r.severity]: Number(r.n) }), {}),
        feedback: { expected_activity: cnt('expected_activity'), false_positive: fp, escalate: esc, needs_info: cnt('needs_info'), escalated_share: fp + esc ? Math.round((esc / (fp + esc)) * 1000) / 1000 : null, ci95: wilson(esc, fp + esc) } };
    });
    const missing = !runs.length && !bl.length;
    return { label: LABEL, stale_run_minutes: STALE_RUN_MIN, detections, worker, mode: worker && worker.ueba ? worker.ueba.mode : null, schema: worker && worker.ueba ? worker.ueba.schema : null,
      note: missing ? 'No UEBA run has been recorded yet: the ai service has not completed a pass (migration 013 missing, UEBA_MODE=off, or the service has not started). Nothing can be concluded about any entity.' : null };
  }));

  // ---- coverage: what the catalog says each detection needs, and whether this deployment is producing it right now
  app.get('/ueba/coverage', ...h('read', async () => {
    if (covCache && Date.now() - covCache.at < COV_TTL_MS) return covCache.body;
    const [ev, pr] = await Promise.all([
      ch.query(`SELECT count() AS events, uniqExactIf(asset_id, family = 'heartbeat') AS hb_assets, countIf(has(rule_groups, 'authentication_failed') OR has(rule_groups, 'invalid_login')) AS auth_failed,
        countIf(has(rule_groups, 'authentication_failed') AND user != '') AS auth_failed_user, countIf(has(rule_groups, 'authentication_success')) AS auth_ok, countIf(has(rule_groups, 'authentication_success') AND user != '') AS auth_ok_user,
        countIf(has(rule_groups, 'authentication_success') AND src_ip != '') AS auth_ok_src, countIf(hasAny(rule_groups, ['sudo', 'su', 'adduser', 'elevation_of_privilege'])) AS priv, uniqExactIf(asset_id, has(rule_groups, 'authentication_success')) AS auth_assets
        FROM siem.events WHERE ts > now64(3) - INTERVAL 7 DAY`),
      ch.query('SELECT count() AS rows, uniqExact(asset_id) AS assets, uniqExact(snapshot_id) AS snapshots FROM siem.processes')]);
    const e = ev[0] || {}; const p = pr[0] || {}; const n = (k) => Number(e[k] || 0);
    const live = {
      failed_login_burst: { signal_events_7d: n('auth_failed'), with_user_pct: n('auth_failed') ? Math.round((100 * n('auth_failed_user')) / n('auth_failed')) : null, assets_reporting: n('hb_assets') },
      new_login_source: { signal_events_7d: n('auth_ok'), with_user_pct: n('auth_ok') ? Math.round((100 * n('auth_ok_user')) / n('auth_ok')) : null, with_source_pct: n('auth_ok') ? Math.round((100 * n('auth_ok_src')) / n('auth_ok')) : null, assets_reporting: n('hb_assets') },
      unusual_login_hour: { signal_events_7d: n('auth_ok'), with_user_pct: n('auth_ok') ? Math.round((100 * n('auth_ok_user')) / n('auth_ok')) : null, assets_reporting: n('hb_assets') },
      privilege_activity_spike: { signal_events_7d: n('priv'), assets_reporting: n('hb_assets') },
      rare_process: { signal_events_7d: Number(p.snapshots || 0), assets_reporting: Number(p.assets || 0), note: 'siem.processes keeps 7 days; "signal" counts process snapshots' } };
    const detections = CATALOG.detections.map((d) => { const l = live[d.id] || {}; const sig = Number(l.signal_events_7d || 0);
      return { ...d, live: l, data_state: sig === 0 ? 'no_signal' : (l.with_user_pct !== null && l.with_user_pct !== undefined && l.with_user_pct < 50 ? 'weak_identity' : 'available') }; });
    const body = { generated_at: new Date().toISOString(), cache_seconds: COV_TTL_MS / 1000, detections, unsupported: CATALOG.unsupported,
      note: '"no_signal" means this deployment produced no matching events in the last 7 days (no such rule fired, the source is not collected, or the hosts are silent): the detection cannot say anything. "weak_identity" means fewer than half of the matching events carry a user.' };
    covCache = { at: Date.now(), body };
    return body;
  }));
  module.exports._resetCache = () => { covCache = null; };
};
module.exports.CATALOG = CATALOG;
