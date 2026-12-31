'use strict';
const crypto = require('crypto');
const ch = require('../ch');
const audit = require('../audit');
const { safeJson } = require('./security');
const auth = require('../auth');
const { where } = require('../filters');

const GW = (process.env.AI_GATEWAY_URL || 'http://ai:8090').replace(/\/$/, '');
const TOKEN = process.env.AI_SERVICE_TOKEN || '';
const ENABLED = String(process.env.AI_ENABLED ?? 'true').toLowerCase() !== 'false';


// What a failed or unhealthy analysis looks like to a browser. The worker stores the provider's own error text (host names, ports, a slice of the model server's reply, database messages),
// which is useful to an administrator and is not something every viewer should read, so everyone gets a fixed sentence per kind and only administrators also get the stored detail.
const ERROR_TEXT = {
  unavailable: 'The local model server could not be reached.', timeout: 'The model did not answer within the time limit.', circuit_open: 'The model was skipped for a short while after repeated failures.',
  model_missing: 'The configured model is not installed on the model server.', bad_response: 'The model server returned a reply this application cannot use.', too_large: 'The model reply was larger than the allowed size and was discarded.',
  invalid_response: 'The model replied, but the reply did not match the required format or limits and was discarded.', no_evidence: 'There was not enough stored data to build evidence for this alert group.',
  evidence_error: 'The evidence for this alert group could not be prepared.', internal_error: 'The analysis worker hit an internal error.', disabled: 'AI analysis is turned off.',
};
const WAITS = ['unavailable', 'timeout', 'circuit_open', 'model_missing'];
const isAdmin = (req) => !!(req.user && auth.can(req.user.role, 'admin'));
function publicError(kind, raw, admin) {
  const k = String(kind || '').slice(0, 40);
  return { kind: k, text: ERROR_TEXT[k] || (k ? 'The analysis did not complete.' : ''), waits: WAITS.includes(k), ...(admin && raw ? { detail: String(raw).slice(0, 300) } : {}) };
}
// the runtime document carries provider and worker error strings: keep the fact (reachable or not, which component) and drop the text unless the viewer is an administrator
function publicRuntime(d, admin) {
  if (!d || admin) return d;
  const out = { ...d };
  if (out.ollama) out.ollama = { ...out.ollama, endpoint: undefined, error: out.ollama.reachable === false ? 'The model server is not reachable.' : null };
  if (out.runtime) out.runtime = { ...out.runtime, last_error: out.runtime.last_error ? String(out.runtime.last_error).split(':')[0].slice(0, 40) : null };
  if (out.errors && typeof out.errors === 'object') out.errors = Object.fromEntries(Object.keys(out.errors).map((k) => [k, 'failed (details are visible to administrators)']));
  if (out.detect && out.detect.last_error) out.detect = { ...out.detect, last_error: 'see administrators' };
  if (out.slack && out.slack.last_error) out.slack = { ...out.slack, last_error: 'see administrators' };
  return out;
}
const BANDS = { low: [0, 6], medium: [7, 9], high: [10, 12], critical: [13, 15] };
const epoch = (t) => !t || String(t).startsWith('1970');
const num = (v) => Number(v) || 0;

async function gw(path, opts = {}) {
  return fetch(GW + path, { ...opts, headers: { 'X-Service-Token': TOKEN, 'Content-Type': 'application/json' }, signal: AbortSignal.timeout(opts.timeout || 280000) });
}

module.exports = (app, h) => {
  app.get('/ai/status', ...h('read', async () => {
    if (!ENABLED) return { enabled: false, reachable: false, reason: 'AI_ENABLED=false' };
    try {
      const r = await fetch(GW + '/healthz', { signal: AbortSignal.timeout(3000) });
      const j = await r.json();
      return { enabled: j.enabled !== false, reachable: true, ...j };
    } catch (e) { return { enabled: true, reachable: false, reason: 'AI gateway unreachable' }; }
  }));

  async function alertContext(id) {
    const a = (await ch.query('SELECT alert_id, ts, rule_id, level, description, groups, mitre_ids, mitre_tactics, asset_id, hostname, user, src_ip, dst_ip, process, location, event_ids, full_log, source FROM siem.alerts WHERE alert_id = {id:String} LIMIT 1', { id }))[0];
    if (!a) return null;
    const [events, related, iocs] = await Promise.all([
      ch.query('SELECT event_id, ts, family, severity, message, user, src_ip, process FROM siem.events WHERE event_id IN {ids:Array(String)} AND ts BETWEEN {a:DateTime64(3)} - INTERVAL 1 DAY AND {a:DateTime64(3)} + INTERVAL 1 DAY LIMIT 15', { ids: a.event_ids, a: a.ts }),
      ch.query(`SELECT alert_id, ts, rule_id, level, description, asset_id, src_ip, user FROM siem.alerts WHERE alert_id != {id:String} AND ts BETWEEN {a:DateTime64(3)} - INTERVAL 30 MINUTE AND {a:DateTime64(3)} + INTERVAL 30 MINUTE
        AND (asset_id = {as:String} OR (src_ip != '' AND src_ip = {ip:String}) OR (user != '' AND user = {u:String})) ORDER BY ts LIMIT 15`, { id, a: a.ts, as: a.asset_id, ip: a.src_ip, u: a.user }),
      ch.query('SELECT ioc_type, ioc_value, feed, confidence FROM siem.ioc_matches WHERE event_id IN {ids:Array(String)} LIMIT 10', { ids: a.event_ids })]);
    const { full_log, event_ids, ...alert } = a;
    return { context: { alert: { ...alert, full_log: String(full_log).slice(0, 1500), event_ids }, events, related, threat_intel_matches: iocs }, ids: event_ids };
  }

  app.post('/ai/analyze', ...h('ai', async (req) => {
    const b = req.body || {};
    const kind = ['triage', 'summary', 'related'].includes(b.kind) ? b.kind : 'triage';
    const stype = b.subject_type === 'investigation' ? 'investigation' : 'alert';
    const sid = String(b.subject_id || '').slice(0, 80);
    if (!ENABLED) return { status: 'disabled', error: 'AI analysis is disabled (AI_ENABLED=false). Detections and dashboards are unaffected.' };
    let ctx;
    if (stype === 'alert') ctx = await alertContext(sid);
    else {
      const inv = (await ch.query('SELECT alert_ids FROM siem.investigations FINAL WHERE investigation_id = {id:String}', { id: sid }))[0];
      if (inv) {
        const als = await Promise.all(inv.alert_ids.slice(0, 8).map((x) => alertContext(x)));
        const ok = als.filter(Boolean);
        ctx = ok.length ? { context: { alerts: ok.map((x) => x.context.alert), events: ok.flatMap((x) => x.context.events).slice(0, 25), related: [] } } : null;
      }
    }
    if (!ctx) return { __status: 404, error: 'subject not found' };
    const id = 'ai-' + crypto.randomBytes(8).toString('hex'); const now = ch.ts(new Date());
    let out; let http = 0;
    try {
      const r = await gw('/v1/analyze', { method: 'POST', body: JSON.stringify({ kind, subject: { type: stype, id: sid }, context: ctx.context }) });
      http = r.status; out = await r.json();
    } catch (e) { out = { status: 'error', error: 'AI gateway unreachable or timed out' }; }
    const row = {
      analysis_id: id, ts: now, kind, subject_type: stype, subject_id: sid, requested_by: req.user.name, status: out.status || 'error',
      model: out.model || '', model_digest: out.model_digest || '', summary: out.summary || '', structured: JSON.stringify(out.structured || {}),
      confidence: out.confidence || '', uncertainty: out.uncertainty || '', cited_event_ids: out.cited_event_ids || [], redactions: out.redactions || 0,
      duration_ms: out.duration_ms || 0, prompt_hash: out.prompt_hash || '', error: String(out.error || '').slice(0, 300),
    };
    await ch.insert('ai_analyses', [row]);
    audit.log(req, 'ai.analyze', `${stype}:${sid}`, `${kind} -> ${row.status}`, row.status === 'ok' ? 'ok' : 'error');
    return { analysis_id: id, ...row, structured: out.structured || null, disclaimer: out.disclaimer || 'AI assistance - not a detection.', http };
  }));

  app.get('/ai/analyses', ...h('read', async (req) => {
    const c = ['1']; const params = {};
    for (const [q, col] of [['kind', 'kind'], ['status', 'status'], ['subject_id', 'subject_id']]) if (req.query[q]) { params['f_' + q] = String(req.query[q]).slice(0, 80); c.push(`${col} = {f_${q}:String}`); }
    const rows = await ch.query(`SELECT a.analysis_id AS analysis_id, a.ts AS ts, a.kind AS kind, a.subject_type AS subject_type, a.subject_id AS subject_id, a.requested_by AS requested_by,
      a.status AS status, a.model AS model, a.model_digest AS model_digest, a.summary AS summary, a.structured AS structured, a.confidence AS confidence, a.uncertainty AS uncertainty,
      a.cited_event_ids AS cited_event_ids, a.redactions AS redactions, a.duration_ms AS duration_ms, a.error AS error, f.up AS up, f.down AS down
      FROM siem.ai_analyses AS a LEFT JOIN (SELECT analysis_id, countIf(rating > 0) AS up, countIf(rating < 0) AS down FROM siem.ai_feedback GROUP BY analysis_id) AS f ON a.analysis_id = f.analysis_id
      WHERE ${c.join(' AND ').replace(/\b(kind|status|subject_id)\b/g, 'a.$1')} ORDER BY ts DESC LIMIT 100`, params);
    return { rows: rows.map((r) => ({ ...r, structured: safeJson(r.structured) })) };
  }));
  app.get('/dashboards/ai', ...h('read', async () => {
    const [k, fb] = await Promise.all([
      ch.query("SELECT count() AS total, countIf(status = 'ok') AS ok, countIf(status = 'error') AS errors, countIf(status = 'disabled') AS disabled, round(avgIf(duration_ms, status = 'ok') / 1000, 1) AS avg_s, sum(redactions) AS redactions FROM siem.ai_analyses"),
      ch.query('SELECT countIf(rating > 0) AS up, countIf(rating < 0) AS down FROM siem.ai_feedback')]);
    return { kpis: k[0], feedback: fb[0] };
  }));
  // ===================== background analysis (NDR-style): queue + structured reports, read-only for the model =====================
  const gkey = (asset, rule) => crypto.createHash('sha256').update(`${asset}|${rule}`).digest('hex').slice(0, 16);   // same value as backend/services/ai/aievidence.group_key
  const J = (v, d) => { try { return v ? JSON.parse(v) : d; } catch { return d; } };
  const CONN = ['unavailable', 'timeout', 'circuit_open', 'model_missing'];
  const LABEL = 'AI-generated analysis: advisory hypotheses from the evidence below, not confirmed security facts. It cannot change severity, status, notifications or trigger any action.';

  app.get('/ai/report', ...h('read', async (req) => {
    const id = String(req.query.alert_id || '').slice(0, 80);
    const a = (await ch.query('SELECT asset_id, rule_id, level FROM siem.alerts WHERE alert_id = {id:String} LIMIT 1', { id }))[0];
    if (!a) return { __status: 404, error: 'alert not found' };
    const gk = gkey(a.asset_id, a.rule_id); const admin = isAdmin(req);
    const [reps, jobs] = await Promise.all([
      ch.query('SELECT * FROM siem.ai_reports WHERE group_key = {g:String} ORDER BY ts DESC LIMIT 1', { g: gk }),
      ch.query('SELECT job_id, status, trigger, attempts, error_kind, error, created_ts, updated_ts, next_attempt_ts, requested_by FROM siem.ai_jobs FINAL WHERE group_key = {g:String} ORDER BY created_ts DESC LIMIT 8', { g: gk })]);
    const rep = reps[0], latest = jobs[0];
    let status = 'none';
    if (!ENABLED) status = 'not_configured';
    else if (latest && latest.status === 'running') status = 'running';
    else if (latest && latest.status === 'pending') status = CONN.includes(latest.error_kind) ? 'unavailable' : 'pending';
    else if (rep) status = 'completed';
    else if (latest && latest.status === 'failed') status = 'failed';
    // Is the report still a description of the group? Alerts that arrived after it was written are not in it.
    let stale = null;
    if (rep) {
      const since = (await ch.query('SELECT count() AS n, max(ts) AS last_ts FROM siem.alerts WHERE asset_id = {a:String} AND rule_id = {r:String} AND ts > {rts:DateTime64(3)}', { a: a.asset_id, r: a.rule_id, rts: rep.ts }))[0] || {};
      const t = Date.parse(String(rep.ts).replace(' ', 'T') + 'Z');
      stale = { alerts_since: num(since.n), last_alert_ts: num(since.n) ? since.last_ts : null, age_s: Number.isNaN(t) ? null : Math.max(0, Math.round((Date.now() - t) / 1000)), current_level: num(a.level), report_level: num(rep.level) };
    }
    const report = rep ? { id: rep.report_id, ts: rep.ts, model: rep.model, model_digest: rep.model_digest, prompt_version: rep.prompt_version, schema_version: rep.schema_version, trigger: rep.trigger, duration_ms: Number(rep.duration_ms),
      alert_count: Number(rep.alert_count), level: Number(rep.level), result: J(rep.result, {}), validation: J(rep.validation, {}), disagreement: J(rep.disagreement, null), evidence: J(rep.evidence, {}), refs: J(rep.refs, {}), evidence_hash: rep.evidence_hash, sanitization: J(rep.sanitization, {}),
      anchor_alert_id: rep.anchor_alert_id, asset_id: rep.asset_id, hostname: rep.hostname, rule_id: rep.rule_id, description: rep.description, synthetic: Number(rep.synthetic) } : null;
    const failure = latest && latest.status === 'failed' ? { ...publicError(latest.error_kind, latest.error, admin), at: latest.updated_ts } : null;
    const prog = latest && ['pending', 'running'].includes(latest.status) ? { status: latest.status, attempts: Number(latest.attempts), last_error: latest.error_kind ? publicError(latest.error_kind, latest.error, admin) : null, next_attempt_ts: latest.next_attempt_ts } : null;
    return { enabled: ENABLED, status, label: LABEL, group_key: gk, level: Number(a.level), report, stale, in_progress: prog, last_failure: failure,
      history: jobs.map((j) => ({ job_id: j.job_id, status: j.status, trigger: j.trigger, error_kind: j.error_kind, created_ts: j.created_ts })) };
  }));

  app.get('/ai/runtime', ...h('read', async (req) => {
    if (!ENABLED) return { enabled: false, reason: 'AI_ENABLED=false: the AI explanation layer is turned off. Detection and alerting are unaffected.', worker_running: false };
    try { const r = await gw('/v1/runtime', { timeout: 8000 }); return publicRuntime(await r.json(), isAdmin(req)); }
    catch { return { enabled: true, reason: null, worker_running: false, gateway_unreachable: true, ollama: null, runtime: null, queue: null, versions: null, limits: null }; }
  }));

  app.get('/ai/jobs', ...h('read', async (req) => {
    const w = where(req, { ts: 'j.created_ts', q: ['j.hostname', 'j.asset_id', 'j.rule_id', 'j.description'], synthetic: 'j.synthetic' }); const c = [w.sql]; const p = { ...w.params };
    if (req.query.status && ['pending', 'running', 'completed', 'failed'].includes(req.query.status)) { p.st = req.query.status; c.push('j.status = {st:String}'); }
    const bands = String(req.query.band || '').split(',').filter((b) => Object.prototype.hasOwnProperty.call(BANDS, b));
    if (bands.length) c.push('(' + bands.map((b) => `(j.level >= ${BANDS[b][0]} AND j.level <= ${BANDS[b][1]})`).join(' OR ') + ')');
    if (req.query.flag === 'warnings') c.push("JSONLength(r.validation, 'warnings') > 0");
    if (req.query.flag === 'disagrees') c.push("JSONExtractBool(r.disagreement, 'disagrees') = 1");
    const dir = String(req.query.order || '').toLowerCase() === 'asc' ? 'ASC' : 'DESC';
    const order = req.query.sort === 'level' ? `j.level ${dir}, j.created_ts DESC` : `j.created_ts ${dir}`;
    const limit = [25, 50, 100, 200].includes(Number(req.query.limit)) ? Number(req.query.limit) : 50; const offset = Math.min(Math.max(parseInt(req.query.offset || '0', 10) || 0, 0), 10000);
    const from = 'FROM siem.ai_jobs AS j FINAL LEFT JOIN siem.ai_reports AS r ON r.report_id = j.job_id';
    const [rows, tot] = await Promise.all([ch.query(`SELECT j.job_id AS job_id, j.group_key AS group_key, j.anchor_alert_id AS anchor_alert_id, j.asset_id AS asset_id, j.hostname AS hostname, j.rule_id AS rule_id, j.description AS description, j.level AS level,
        j.alert_count AS alert_count, j.status AS status, j.trigger AS trigger, j.attempts AS attempts, j.error_kind AS error_kind, j.error AS error, j.created_ts AS created_ts, j.updated_ts AS updated_ts, j.synthetic AS synthetic,
        r.model AS model, r.duration_ms AS duration_ms, JSONExtractString(r.result, 'assessment') AS assessment, JSONExtractString(r.result, 'analysis_confidence') AS confidence, JSONExtractString(r.result, 'outcome_view') AS outcome,
        JSONLength(r.validation, 'warnings') AS warnings, JSONExtractBool(r.disagreement, 'disagrees') AS disagrees
      ${from} WHERE ${c.join(' AND ')} ORDER BY ${order} LIMIT {lim:UInt32} OFFSET {off:UInt32}`, { ...p, lim: limit, off: offset }),
    ch.query(`SELECT count() AS n ${from} WHERE ${c.join(' AND ')}`, p)]);
    const admin = isAdmin(req);
    return { rows: rows.map(({ error, ...x }) => ({ ...x, error_info: x.error_kind ? publicError(x.error_kind, error, admin) : null })), total: num(tot[0] && tot[0].n), limit, offset,
      range: { from: w.time.from, to: w.time.to }, note: 'Jobs are kept 90 days and reports 180 days. The time range filters when the analysis was queued.' };
  }));

  // Which recent alert groups have an analysis, which are waiting, and which have none. This is what tells an analyst whether "no analysis" means "nothing to analyse" or "not analysed".
  app.get('/ai/coverage', ...h('read', async (req) => {
    let lim = null;
    if (ENABLED) { try { const r = await gw('/v1/runtime', { timeout: 4000 }); lim = ((await r.json()) || {}).limits || null; } catch { lim = null; } }
    const minLevel = Math.min(15, Math.max(1, parseInt((lim && lim.min_level) || process.env.AI_MIN_LEVEL || '10', 10) || 10));
    const d = where(req, { synthetic: 'synthetic' });
    const rows = await ch.query(`SELECT g.asset_id AS asset_id, g.rule_id AS rule_id, g.hostname AS hostname, g.lvl AS lvl, g.n AS n, g.anchor AS anchor, g.description AS description, g.last_ts AS last_ts, g.demo AS demo,
        r.report_ts AS report_ts, r.report_n AS report_n, j.job_status AS job_status, j.job_error_kind AS job_error_kind
      FROM (SELECT asset_id, rule_id, any(hostname) AS hostname, max(level) AS lvl, count() AS n, argMax(alert_id, ts) AS anchor, any(description) AS description, max(ts) AS last_ts, max(synthetic) AS demo,
          lower(substring(hex(SHA256(concat(asset_id, '|', rule_id))), 1, 16)) AS gk
        FROM siem.alerts WHERE ts > now() - INTERVAL 6 HOUR AND level >= {ml:UInt8} AND source != 'ai-detector' AND ${d.sql} GROUP BY asset_id, rule_id) AS g
      LEFT JOIN (SELECT group_key, max(ts) AS report_ts, argMax(alert_count, ts) AS report_n FROM siem.ai_reports GROUP BY group_key) AS r ON g.gk = r.group_key
      LEFT JOIN (SELECT group_key, argMax(status, updated_ts) AS job_status, argMax(error_kind, updated_ts) AS job_error_kind FROM siem.ai_jobs FINAL GROUP BY group_key) AS j ON g.gk = j.group_key
      ORDER BY lvl DESC, n DESC LIMIT 300`, { ...d.params, ml: minLevel });
    const out = rows.map((x) => { const has = !epoch(x.report_ts); const st = ['pending', 'running'].includes(x.job_status) ? x.job_status : has ? (String(x.last_ts) > String(x.report_ts) ? 'stale' : 'analysed') : x.job_status === 'failed' ? 'failed' : 'none';
      return { asset_id: x.asset_id, rule_id: x.rule_id, hostname: x.hostname, level: num(x.lvl), alert_count: num(x.n), anchor_alert_id: x.anchor, description: x.description, last_alert_ts: x.last_ts, synthetic: num(x.demo), state: st,
        analysed_at: has ? x.report_ts : null, error_info: st === 'failed' ? publicError(x.job_error_kind, '', false) : null }; });
    const count = (k) => out.filter((x) => x.state === k).length;
    return { enabled: ENABLED, window_h: 6, min_level: minLevel, auto: lim ? !!lim.auto : null, scan_batch: lim ? lim.scan_batch : null, groups: out.length, capped: rows.length >= 300,
      counts: { analysed: count('analysed'), stale: count('stale'), queued: count('pending') + count('running'), failed: count('failed'), none: count('none') },
      needs_attention: out.filter((x) => ['none', 'failed', 'stale'].includes(x.state)).slice(0, 25),
      note: `Alert groups are one rule on one asset. Only groups with an alert at level ${minLevel} or higher in the last 6 hours are considered for analysis, and the worker analyses a few per scan, so some groups wait or are never picked up. "Stale" means alerts arrived after the analysis was written.` };
  }));

  const hits = new Map();
  app.post('/ai/reanalyze', ...h('ai', async (req) => {
    if (!ENABLED) return { __status: 400, error: 'AI analysis is disabled (AI_ENABLED=false)' };
    const id = String((req.body || {}).alert_id || '').slice(0, 80); if (!id) return { __status: 400, error: 'alert_id required' };
    const now = Date.now(); const arr = (hits.get(req.user.name) || []).filter((t) => now - t < 60000);
    if (arr.length >= 5) return { __status: 429, error: 'Too many analysis requests. Try again in a minute.' };
    arr.push(now); hits.set(req.user.name, arr);
    let r; try { r = await gw('/v1/enqueue', { method: 'POST', body: JSON.stringify({ alert_id: id, requested_by: req.user.name }), timeout: 15000 }); } catch { return { __status: 502, error: 'AI gateway unreachable' }; }
    const out = await r.json().catch(() => ({}));
    if (r.status === 404) return { __status: 404, error: 'alert not found' };
    if (!r.ok && !out.note) return { __status: 502, error: out.error || 'could not queue the analysis' };
    audit.log(req, 'ai.reanalyze', id, out.queued ? 'queued' : (out.note || 'not queued'));
    return out;
  }));

  app.post('/ai/analyses/:id/feedback', ...h('feedback', async (req) => {
    const b = req.body || {}; const r = Number(b.rating);
    if (![1, -1].includes(r)) return { __status: 400, error: 'rating must be 1 or -1' };
    await ch.insert('ai_feedback', [{ analysis_id: req.params.id, ts: ch.ts(new Date()), user: req.user.name, rating: r, comment: String(b.comment || '').slice(0, 500) }]);
    audit.log(req, 'ai.feedback', req.params.id, String(r));
    return { ok: true };
  }));
};
module.exports._pure = { publicError, publicRuntime, ERROR_TEXT, BANDS, epoch };
