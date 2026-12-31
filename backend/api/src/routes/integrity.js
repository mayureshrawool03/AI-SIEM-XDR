'use strict';
// Integrity Monitoring detail (docs/integrity-monitoring.md). The list and chart routes stay in intel.js. Nothing here reverts a file or changes a host.
//   GET  /fim/monitoring?asset=&demo=          every host with its monitoring state, monitored paths, last reported scan, files and baselines
//   GET  /fim/change/:id                       one change: observed values, baseline, review, related alerts and incidents, guidance, saved AI explanation
//   POST /fim/change/:id/review  (triage)      a person records approved | unexplained | unknown, reviewed and confirmed; appended to the history and the audit log
//   POST /fim/change/:id/ai      (ai)          optional AI explanation     GET /fim/change/:id/ai-job
const ch = require('../ch');
const auth = require('../auth');
const audit = require('../audit');
const M = require('../recommend/model');
const store = require('../recommend/store');
const F = require('../fim/model');
const G = require('../guidance');

const ID = /^[A-Za-z0-9._:-]{4,120}$/;
const subject = (id) => 'fim:' + id;
const notFound = { __status: 404, error: 'this change record does not exist (it may have aged out of retention)' };
const log = (what, e) => console.error(`integrity: ${what}:`, String(e.message).slice(0, 200));
const COLS = 'event_id, toString(ts) AS at, asset_id, hostname, path, change_type, is_baseline, old_sha256, new_sha256, old_size, new_size, old_mode, new_mode, old_owner, new_owner, user, process, attribution, severity, rule_id, synthetic';
const shape = (r) => ({ ...r, at: undefined, ts: M.iso(r.at), severity: Number(r.severity) });

/** the review recorded for each change id -> Map(id -> { status, by, ts, note }); null when the history table cannot be read */
async function reviews(ids) {
  if (!ids.length) return new Map();
  try {
    const rows = await ch.query("SELECT rec_id, argMax(new_status, ts) AS status, argMax(user, ts) AS by_user, argMax(note, ts) AS note, toString(max(ts)) AS at FROM siem.recommendation_actions WHERE rec_id IN {ids:Array(String)} AND new_status != '' GROUP BY rec_id", { ids: ids.map(subject) });
    return new Map(rows.map((r) => [r.rec_id.slice(4), { status: F.reviewOf(r.status), by: r.by_user, note: r.note, ts: M.iso(r.at) }]));
  } catch (e) { log('reviews', e); return null; }
}

module.exports = (app, h) => {
  app.get('/fim/monitoring', ...h('read', async (req) => {
    const asset = String(req.query.asset || '').slice(0, 200); const only = asset ? ' AND asset_id = {a:String}' : ''; const p = asset ? { a: asset } : {};
    const demo = req.query.demo === 'hide' ? ' AND synthetic = 0' : req.query.demo === 'only' ? ' AND synthetic = 1' : '';
    const notes = [];
    const soft = async (what, label, fn) => { try { return await fn(); } catch (e) { log(what, e); notes.push(`${label} could not be read.`); return null; } };
    const [hosts, status, files, events] = await Promise.all([
      ch.query(`SELECT asset_id, anyLast(hostname) AS hostname, toString(max(last_heartbeat)) AS heartbeat_at, max(synthetic) AS synthetic FROM siem.assets WHERE kind = 'host'${only} GROUP BY asset_id HAVING 1${demo} ORDER BY hostname LIMIT 2000`, p),
      soft('agent status', 'Agent status (migration 022)', () => ch.query(`SELECT asset_id, has_collectors, collectors, stats, toString(reported_ts) AS reported_at FROM siem.agent_status FINAL WHERE 1${only}`, p)),
      soft('file state', 'The current file list', () => ch.query(`SELECT asset_id, countIf(gone = 0) AS files FROM (SELECT asset_id, path, argMax(deleted, last_ts) AS gone FROM siem.fim_state WHERE 1${only} GROUP BY asset_id, path) GROUP BY asset_id`, p)),
      soft('fim events', 'File change records', () => ch.query(`SELECT asset_id, uniqExactIf(path, is_baseline = 1) AS baseline_paths, countIf(is_baseline = 0 AND ts > now() - INTERVAL 7 DAY) AS changes_7d, toString(max(ts)) AS newest_at, toString(maxIf(ts, is_baseline = 0)) AS changed_at FROM siem.fim_events WHERE 1${only} GROUP BY asset_id`, p))]);
    const by = (rows) => new Map((rows || []).map((r) => [r.asset_id, r]));
    const S = by(status), Fm = by(files), E = by(events); const now = Date.now();
    const rows = hosts.map((x) => {
      const s = S.get(x.asset_id); const e = E.get(x.asset_id) || {};
      const m = F.monitorState({ heartbeat: M.iso(x.heartbeat_at), status: s ? { ...s, reported_ts: M.iso(s.reported_at) } : null, statusAvailable: status !== null, now });
      return { asset_id: x.asset_id, hostname: x.hostname || x.asset_id, ...m, heartbeat: M.iso(x.heartbeat_at), files: files === null ? null : Number((Fm.get(x.asset_id) || {}).files || 0),
        baseline_paths: events === null ? null : Number(e.baseline_paths || 0), changes_7d: events === null ? null : Number(e.changes_7d || 0), newest_record: M.iso(e.newest_at), last_change: M.iso(e.changed_at) };
    });
    let config = null;
    const risks = await soft('configuration checks', 'Configuration check results', () => ch.query(`SELECT count() AS n FROM (SELECT check_id, resource_kind, resource_name, namespace, argMax(severity, ts) AS sev FROM siem.config_risks WHERE ts > now() - INTERVAL 7 DAY${only} GROUP BY check_id, resource_kind, resource_name, namespace) WHERE sev IN ('critical', 'high')`, p));
    if (risks) config = { critical_high: Number(risks[0] ? risks[0].n : 0) };
    const counts = {}; for (const r of rows) counts[r.state] = (counts[r.state] || 0) + 1;
    return { hosts: rows, counts, states: Object.fromEntries(Object.entries(F.STATES).map(([k, v]) => [k, { label: v[0], help: v[1] }])), config, notes, generated: new Date(now).toISOString() };
  }));

  async function load(id) {
    if (!ID.test(id)) return null;
    const c = (await ch.query(`SELECT ${COLS} FROM siem.fim_events WHERE event_id = {id:String} LIMIT 1`, { id }))[0];
    if (!c || Number(c.is_baseline)) return null;
    const change = shape(c); const key = { a: c.asset_id, p: c.path }; const unavailable = [];
    const soft = async (label, fn, fallback) => { try { return await fn(); } catch (e) { log(label, e); unavailable.push(label); return fallback; } };
    const baseline = await soft('baseline', async () => { const r = (await ch.query(`SELECT ${COLS} FROM siem.fim_events WHERE asset_id = {a:String} AND path = {p:String} AND is_baseline = 1 ORDER BY ts ASC LIMIT 1`, key))[0]; return r ? shape(r) : null; }, undefined);
    const history = await soft('history', async () => (await ch.query(`SELECT ${COLS} FROM siem.fim_events WHERE asset_id = {a:String} AND path = {p:String} ORDER BY ts DESC LIMIT 50`, key)).map(shape), []);
    const alerts = await soft('related alerts', () => ch.query('SELECT alert_id, toString(ts) AS at, level, rule_id, description FROM siem.alerts FINAL WHERE asset_id = {a:String} AND has(event_ids, {e:String}) ORDER BY level DESC LIMIT 20', { a: c.asset_id, e: id }), []);
    const incidents = alerts.length ? await soft('related incidents', () => ch.query("SELECT DISTINCT i.incident_id AS incident_id, i.title AS title, i.severity AS severity FROM (SELECT incident_id FROM siem.incident_members FINAL WHERE alert_id IN {ids:Array(String)}) AS m INNER JOIN (SELECT * FROM siem.incidents FINAL WHERE merged_into = '') AS i ON i.incident_id = m.incident_id LIMIT 10", { ids: alerts.map((x) => x.alert_id) }), []) : [];
    const cmp = baseline === undefined ? { state: 'unavailable', label: 'Baseline unavailable', text: 'The baseline record could not be read.', differences: [] } : F.againstBaseline(change, baseline);
    const rv = await reviews([id]); const review = rv === null ? { status: 'unknown', unavailable: true } : rv.get(id) || { status: 'unknown' };
    const seen = F.observed(change);
    const facts = []; const fact = (label, value) => facts.push({ ref: 'E' + (facts.length + 1), label, value: M.clip(value, 300) });
    fact('Host', change.hostname || change.asset_id); fact('File path', change.path); fact('Change', `${change.change_type} at ${M.utcText(change.ts)}`); fact('Observed', seen.join(' '));
    fact('Comparison with baseline', `${cmp.label}. ${cmp.text} ${cmp.differences.join('; ')}`.trim()); if (baseline) fact('Baseline recorded', M.utcText(baseline.ts));
    fact('Attribution', change.attribution === 'owner_only' ? `only the file owner is known (${change.new_owner || change.old_owner || 'not recorded'}); who or what changed it is not recorded` : `${change.attribution}${change.process ? ', process ' + change.process : ''}`);
    fact('Detection rule', change.rule_id ? `${change.rule_id}, level ${change.severity}` : 'no rule matched');
    for (const a of alerts.slice(0, 4)) fact('Related alert', `${a.description} (level ${a.level})`);
    fact('Review recorded', F.REVIEW[review.status][0]);
    const unknown = ['File contents are not collected, so what changed inside the file is not known.', 'Whether the change was approved is not known unless a person records it.'];
    return { change, baseline: baseline || null, comparison: cmp, observed: seen, history, alerts: alerts.map((a) => ({ ...a, at: undefined, ts: M.iso(a.at) })), incidents, review, guidance: F.guidance(change, cmp, alerts), unavailable, facts, unknown,
      evidence: G.evidenceOf(`File change on ${change.hostname || change.asset_id}: ${change.path}`, facts, unknown) };
  }

  app.get('/fim/change/:id', ...h('read', async (req) => {
    const d = await load(String(req.params.id || '')); if (!d) return notFound;
    const { evidence, ...rest } = d;
    return { ...rest, ...(await G.view(subject(d.change.event_id), evidence, req)), review_labels: Object.fromEntries(Object.entries(F.REVIEW).map(([k, v]) => [k, { label: v[0], help: v[1] }])), can: { review: auth.can(req.user.role, 'triage'), ai: auth.can(req.user.role, 'ai') } };
  }));
  app.post('/fim/change/:id/review', ...h('triage', async (req) => {
    const b = req.body || {}; const status = String(b.status || ''); const note = String(b.note || '').trim().slice(0, 1000);
    if (!F.REVIEW[status]) return { __status: 400, error: 'status must be approved, unexplained or unknown' };
    if (b.confirm !== true) return { __status: 400, error: 'the change was not confirmed' };
    if (status !== 'unknown' && note.length < 5) return { __status: 400, error: status === 'approved' ? 'say what approved it (for example a change ticket), at least 5 characters' : 'say what was checked, at least 5 characters' };
    const d = await load(String(req.params.id || '')); if (!d) return notFound;
    try { await store.add(req, subject(d.change.event_id), 'fim_review', { status, note, data: { path: d.change.path, asset_id: d.change.asset_id } }); }
    catch (e) { if (e.unavailable) return { __status: 503, error: e.message }; throw e; }
    audit.log(req, 'fim.review', d.change.event_id, `${d.review.status} -> ${status}: ${d.change.hostname || d.change.asset_id} ${d.change.path}${note ? ' | note: ' + note : ''}`);
    return { ok: true, status };
  }));
  app.post('/fim/change/:id/ai', ...h('ai', async (req) => {
    const d = await load(String(req.params.id || '')); if (!d) return notFound;
    const hosts = (await ch.query('SELECT anyLast(hostname) AS hostname FROM siem.assets GROUP BY asset_id LIMIT 5000').catch(() => [])).map((r) => r.hostname).filter(Boolean);
    return G.start(req, subject(d.change.event_id), 'integrity', d.evidence, hosts);
  }));
  app.post('/fim/change/:id/ai-cancel', ...h('ai', async (req) => { const id = String(req.params.id || ''); return ID.test(id) ? G.cancel(req, subject(id)) : notFound; }));
  app.get('/fim/change/:id/ai-job', ...h('read', async (req) => { const id = String(req.params.id || ''); return ID.test(id) ? G.job(subject(id), req) : notFound; }));
};
module.exports.reviews = reviews;
