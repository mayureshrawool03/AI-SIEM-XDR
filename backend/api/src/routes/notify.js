'use strict';
// Slack notifications for findings, administrators only (README "Slack notifications for findings").
//   GET  /admin/slack            settings, connection state (from the AI service), recent deliveries and their errors. Never the webhook.
//   POST /admin/slack/settings   save thresholds, categories and cooldown (reviewed and confirmed in the console; audited with before and after)
//   POST /admin/slack/test       send a labelled test message now
//   POST /admin/slack/check      evaluate the current findings now instead of waiting for the next pass
//   POST /admin/slack/requeue    give failed (gave up) messages a fresh set of attempts
// OWASP Top 10:2025 alerts are a second stream with their own switch, severities and statuses (settings.owasp; notify/owasp.js).
// start() runs the periodic hand-over. The API runs as replicas: each may hand over the same list; the AI service queues each message once.
const ch = require('../ch');
const audit = require('../audit');
const M = require('../recommend/model');
const N = require('../notify/findings');
const hostAlerts = require('../notify/hosts');
const owaspAlerts = require('../notify/owasp');
const aiSuggest = require('../notify/aisuggest');
const store = require('../recommend/store');
const collect = require('../recommend/collect');

const GW = () => (process.env.AI_GATEWAY_URL || 'http://ai:8090').replace(/\/$/, '');
const TOKEN = () => process.env.AI_SERVICE_TOKEN || '';
const INTERVAL_S = Math.min(Math.max(parseInt(process.env.NOTIFY_FINDINGS_INTERVAL_SEC || '120', 10) || 120, 30), 3600);
const BATCH = 500;                        // host records per request to the AI service
const NOT_SET_UP = 'finding notifications are not set up yet: apply migrations 018 and 025 and their grants';
const OLD_AI = 'the AI service does not support per-host finding notifications yet: deploy the new AI image';
const OLD_AI_OWASP = 'the AI service does not support OWASP alerts yet: deploy the new AI image';
const parse = (s) => { try { return s ? JSON.parse(s) : null; } catch { return null; } };

async function gateway(path, { method = 'GET', body, timeout = 60000 } = {}) {
  let r;
  try { r = await fetch(GW() + path, { method, headers: { 'X-Service-Token': TOKEN(), 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined, signal: AbortSignal.timeout(timeout) }); }
  catch (e) { return { ok: false, status: 502, error: 'the AI service, which sends the Slack messages, could not be reached' }; }
  const j = await r.json().catch(() => ({}));
  if (r.status === 404) return { ok: false, status: 503, error: OLD_AI };
  if (!r.ok) return { ok: false, status: 503, error: M.clip(j.error || j.detail || `the AI service answered ${r.status}`, 240) };
  return { ok: true, body: j };
}
async function readSettings() {
  const rows = await ch.query('SELECT data, updated_by, toString(ts) AS at FROM siem.slack_settings ORDER BY ts DESC LIMIT 1');
  const saved = rows[0] ? parse(rows[0].data) : null;
  return { value: { ...N.DEFAULTS, ...(saved || {}), owasp: { ...N.DEFAULTS.owasp, ...((saved || {}).owasp || {}) }, ai_suggestions: { ...N.DEFAULTS.ai_suggestions, ...((saved || {}).ai_suggestions || {}) } }, updated_by: rows[0] ? rows[0].updated_by : '', updated_ts: rows[0] ? M.iso(rows[0].at) : '' };
}
/** the OWASP stream -> its summary, or { ok: false, error } */
async function handOverOwasp(now = Date.now()) {
  const state = await gateway('/v1/notify/status', { timeout: 8000 });
  if (!state.ok || state.body.owasp_format !== 1) return { ok: false, error: state.ok ? OLD_AI_OWASP : state.error };
  return owaspAlerts.handOver((path, body) => gateway(path, { method: 'POST', body, timeout: 90000 }), now);
}
const OLD_AI_SUG = 'the AI service does not support AI suggestion alerts yet: deploy the new AI image';
/** the AI-suggestion stream -> its summary, or { ok: false, error } */
async function handOverAiSuggestions(settings, now = Date.now()) {
  const state = await gateway('/v1/notify/status', { timeout: 8000 });
  if (!state.ok || state.body.cfgrisk_ai_format !== 1) return { ok: false, error: state.ok ? OLD_AI_SUG : state.error };
  return aiSuggest.handOver((path, body) => gateway(path, { method: 'POST', body, timeout: 90000 }), settings, now);
}
/** every stream that is switched on. One stream failing does not stop the other */
async function handOverAll(settings) {
  const run = async (fn) => { try { return await fn(); } catch (e) { return { ok: false, error: M.clip(e.message, 200) }; } };
  const findings = settings.enabled ? await run(() => handOver()) : null;
  const owasp = settings.owasp.enabled ? await run(() => handOverOwasp()) : null;
  const aiSug = settings.ai_suggestions && settings.ai_suggestions.enabled ? await run(() => handOverAiSuggestions(settings.ai_suggestions)) : null;
  const failed = [findings, owasp, aiSug].find((r) => r && !r.ok);
  lastFailure = failed ? { at: new Date().toISOString(), error: M.clip(failed.error, 240) } : null;
  return { ...(findings || { ok: true, enabled: false }), ok: !failed, ...(failed ? { error: failed.error } : {}), ...(owasp ? { owasp } : {}), ...(aiSug ? { ai_suggestions: aiSug } : {}) };
}
let lastFailure = null;                   // this replica's last background hand-over, shown in the console when it failed
/** reads the current findings, builds one record per affected host and hands them to the sender in batches -> its summary, or { ok: false, error } */
async function handOver(now = Date.now(), announce = null) {
  // an AI service from before one message per host would not know these ids, and could post every existing finding at once: ask first
  const state = await gateway('/v1/notify/status', { timeout: 8000 });
  if (!state.ok || state.body.record_format !== 'host') return { ok: false, error: state.ok ? OLD_AI : state.error };
  const data = await collect.compute('7d', now, { perCategory: collect.DEEP_PER_CATEGORY, internal: true });
  const st = await store.statuses();
  const built = await hostAlerts.build(data, st.statuses, now);
  const readable = N.readableCategories(data.coverage).filter((c) => !built.failed.includes(c));
  const total = {}; const parts = Math.max(1, Math.ceil(built.hosts.length / BATCH)); const preview = []; let remaining = announce ? announce.limit : 0;
  for (let i = 0; i < parts; i++) {
    // "this category has been read" is said only with the LAST batch: said earlier, what is still to come would look new and be posted
    const out = await gateway('/v1/notify/findings', { method: 'POST', body: { findings: built.hosts.slice(i * BATCH, (i + 1) * BATCH), readable_categories: i === parts - 1 ? readable : [], ...(announce && remaining > 0 ? { announce: { ...announce, limit: remaining } } : {}) }, timeout: 90000 });          // the cap is shared by all batches
    if (!out.ok || out.body.ok === false) return { ok: false, error: out.ok ? out.body.error : out.error };
    for (const [k, v] of Object.entries(out.body)) total[k] = typeof v === 'number' ? (total[k] || 0) + v : v;
    if (announce) { remaining -= Number(out.body.announced || 0); if (Array.isArray(out.body.preview)) preview.push(...out.body.preview); }
    if (out.body.enabled === false) break;
  }
  const unread = [...data.coverage.filter((c) => c.state === 'unavailable').map((c) => c.label), ...built.failed.map((c) => `host details of "${M.CATEGORIES[c]}"`)];
  return { ...total, ...(announce && announce.dry_run ? { preview: preview.slice(0, 25) } : {}), no_host: built.no_host, unread_sources: unread, notes: data.notes.filter((n) => /further item/.test(n)) };
}

let running = false;
/** one periodic pass: only while notifications are switched on; never two at once in one replica; never throws */
async function pass() {
  if (running) return null;
  running = true;
  try {
    let s; try { s = await readSettings(); } catch { return null; }          // not set up: nothing to do, the console says why
    if (!s.value.enabled && !s.value.owasp.enabled && !s.value.ai_suggestions.enabled) return null;
    const out = await handOverAll(s.value);
    if (!out.ok) console.warn('slack findings hand-over failed:', String(out.error).slice(0, 200));
    return out;
  } catch (e) { console.warn('slack findings hand-over failed:', String(e.message).slice(0, 200)); return null; } finally { running = false; }
}
function start() { setInterval(pass, INTERVAL_S * 1000).unref(); setTimeout(pass, 20000).unref(); }

module.exports = (app, h) => {
  app.get('/admin/slack', ...h('admin', async () => {
    let settings = null; let settingsError = '';
    try { settings = await readSettings(); } catch (e) { console.error('slack settings read failed:', String(e.message).slice(0, 200)); settingsError = NOT_SET_UP; }
    const conn = await gateway('/v1/notify/status', { timeout: 8000 });
    let deliveries = null; let counts = null; let deliveriesError = '';
    try {
      // the message text itself is not returned: only its one-line fallback, which names the finding
      deliveries = (await ch.query(`SELECT dedupe_key, incident_id, kind, severity, status, attempts, last_error, http_status, JSONExtractString(payload, 'text') AS title, toString(created_ts) AS created_at, toString(sent_ts) AS sent_at, toString(next_attempt_ts) AS next_at
        FROM siem.slack_outbox FINAL ORDER BY created_ts DESC LIMIT 50`)).map((d) => ({ ref: d.incident_id, kind: d.kind, severity: d.severity, status: d.status, attempts: Number(d.attempts), error: M.clip(d.last_error, 240), http_status: Number(d.http_status), title: M.clip(d.title, 200), created_ts: M.iso(d.created_at), sent_ts: M.iso(d.sent_at), next_ts: d.status === 'pending' ? M.iso(d.next_at) : '' }));
      counts = Object.fromEntries((await ch.query('SELECT status, count() AS n FROM siem.slack_outbox FINAL GROUP BY status')).map((r) => [r.status, Number(r.n)]));
    } catch (e) { console.error('slack deliveries read failed:', String(e.message).slice(0, 200)); deliveriesError = 'delivery records are not available: apply migration 018 and its grant'; }
    return { settings: settings ? settings.value : null, updated_by: settings ? settings.updated_by : '', updated_ts: settings ? settings.updated_ts : '', settings_error: settingsError, categories: M.CATEGORIES, limits: N.LIMITS, thresholds: N.THRESHOLDS,
      owasp_options: { severities: owaspAlerts.SEVERITIES, statuses: owaspAlerts.STATUSES }, ai_suggestion_options: { severities: aiSuggest.SEVERITIES, max_started_per_pass: aiSuggest.MAX_START }, last_failure: lastFailure,
      connection: conn.ok ? conn.body : null, connection_error: conn.ok ? '' : conn.error, deliveries, counts, deliveries_error: deliveriesError, interval_s: INTERVAL_S };
  }));

  app.post('/admin/slack/settings', ...h('admin', async (req) => {
    const b = req.body || {};
    if (b.confirm !== true) return { __status: 400, error: 'the change was not confirmed' };
    let before; try { before = (await readSettings()).value; } catch { return { __status: 503, error: NOT_SET_UP }; }
    const v = N.validateSettings(b.settings, before); if (v.error) return { __status: 400, error: v.error };
    try { await ch.insert('slack_settings', [{ ts: ch.ts(new Date()), updated_by: req.user.name, data: JSON.stringify(v.value) }]); }
    catch (e) { console.error('slack settings write failed:', String(e.message).slice(0, 200)); return { __status: 503, error: NOT_SET_UP }; }
    const say = (s) => `${s.enabled ? 'on' : 'off'}, ${s.min_severity}+, ${s.categories.length} categories, cooldown ${s.cooldown_hours} h, ${s.max_per_hour}/h, updates ${s.notify_updates ? 'on' : 'off'}; OWASP ${s.owasp && s.owasp.enabled ? `on (${s.owasp.severities.join('/')}; ${s.owasp.statuses.join('/')})` : 'off'}`;
    audit.log(req, 'notify.slack.settings', 'slack', `before: ${say(before)} | after: ${say(v.value)}`);
    // record what exists now, right away. The answer does not wait long for it: the settings are saved either way, and the check carries on
    let first = null;
    if (v.value.enabled || v.value.owasp.enabled || v.value.ai_suggestions.enabled) {
      let timer; const slow = new Promise((done) => { timer = setTimeout(() => done({ ok: true, pending: true }), 30000); timer.unref(); });
      first = await Promise.race([handOverAll(v.value).catch((e) => ({ ok: false, error: M.clip(e.message, 200) })), slow]); clearTimeout(timer);
    }
    return { ok: true, settings: v.value, first_check: first };
  }));

  app.post('/admin/slack/test', ...h('admin', async (req) => {
    const out = await gateway('/v1/notify/test', { method: 'POST', body: {} });
    const ok = out.ok && out.body.ok === true; const detail = out.ok ? M.clip(out.body.detail, 240) : out.error;
    audit.log(req, 'notify.slack.test', 'slack', detail, ok ? 'ok' : 'failed');
    return { ok, detail };
  }));
  app.post('/admin/slack/check', ...h('admin', async (req) => {
    let s; try { s = await readSettings(); } catch { return { __status: 503, error: NOT_SET_UP }; }
    if (!s.value.enabled && !s.value.owasp.enabled && !s.value.ai_suggestions.enabled) return { __status: 409, error: 'finding notifications, OWASP alerts and AI suggestion alerts are all switched off' };
    const out = await handOverAll(s.value);
    audit.log(req, 'notify.slack.check', 'slack', out.ok ? `${(out.queued || 0) + ((out.owasp || {}).queued || 0)} queued` : out.error, out.ok ? 'ok' : 'failed');
    return out.ok ? out : { __status: 503, error: out.error };
  }));
  // ONE-TIME announcement of findings that already existed when notifications were switched on (they were recorded, not posted). A preview changes nothing; the real request needs confirmation,
  // is capped (default 20, at most 50), posts each finding once, and is audited with who asked and what the choice was.
  app.post('/admin/slack/announce', ...h('admin', async (req) => {
    const b = req.body || {}; const v = N.validateAnnounce(b); if (v.error) return { __status: 400, error: v.error };
    if (!v.value.dry_run && b.confirm !== true) return { __status: 400, error: 'the announcement was not confirmed' };
    let s; try { s = await readSettings(); } catch { return { __status: 503, error: NOT_SET_UP }; }
    if (!s.value.enabled) return { __status: 409, error: 'finding notifications are switched off: switch them on first (an announcement uses the same Slack setup)' };
    if (running) return { __status: 409, error: 'a notification check is running right now: try again in a minute' };
    running = true; let out;
    try { out = await handOver(Date.now(), v.value); } catch (e) { out = { ok: false, error: M.clip(e.message, 200) }; } finally { running = false; }
    const what = `${v.value.dry_run ? 'preview' : 'announce'} ${v.value.min_severity}+ in ${v.value.categories.join(', ')}, limit ${v.value.limit}`;
    audit.log(req, 'notify.slack.announce', 'slack', out.ok ? `${what}: ${v.value.dry_run ? (out.would_announce || 0) + ' would be posted' : (out.queued || 0) + ' queued, ' + (out.announce_held || 0) + ' held back'}` : `${what}: ${out.error}`, out.ok ? 'ok' : 'failed');
    return out.ok ? out : { __status: 503, error: out.error };
  }));
  app.post('/admin/slack/requeue', ...h('admin', async (req) => {
    const out = await gateway('/v1/notify/requeue', { method: 'POST', body: {} });
    if (!out.ok) return { __status: out.status, error: out.error };
    audit.log(req, 'notify.slack.requeue', 'slack', `${out.body.requeued} message(s) queued again`);
    return out.body;
  }));
};
module.exports.start = start;
module.exports.pass = pass;
module.exports.handOver = handOver;
module.exports.handOverOwasp = handOverOwasp;
module.exports.handOverAiSuggestions = handOverAiSuggestions;
