'use strict';
// Recommendations (README "Recommendations").
//   GET  /recommendations?range=24h|7d|30d[&fresh=1]   -> the list, what each data source could contribute, and the status of each
//   GET  /recommendations/item?id=&range=              -> one in full: evidence, blast radius, remediation, history, saved AI analysis
//   POST /recommendations/status   {id, range, status, note, confirm}           (triage)   a person's decision; appended to the history and the audit log
//   POST /recommendations/analyze  {id, range}                                  (ai)       optional AI hypotheses about one recommendation (runs in the background)
//   GET  /recommendations/ai-job?id=                                                       whether that analysis is running, done or failed
//   POST /recommendations/response {id, range, action, target, reason, confirm} (respond)  a REQUEST for a response action, only for a target in the evidence. Nothing is executed.
const crypto = require('crypto');
const http = require('http');
const https = require('https');
const auth = require('../auth');
const audit = require('../audit');
const ch = require('../ch');
const M = require('../recommend/model');
const store = require('../recommend/store');
const collect = require('../recommend/collect');
const ai = require('../recommend/aievidence');
const response = require('./response');
const VF = require('../recommend/vulnfindings');
const attrs = require('../assetattrs');
const ports = require('./ports').helpers;

const GW = () => (process.env.AI_GATEWAY_URL || 'http://ai:8090').replace(/\/$/, '');
const TOKEN = () => process.env.AI_SERVICE_TOKEN || '';
const aiEnabled = () => String(process.env.AI_ENABLED ?? 'true').toLowerCase() !== 'false';
const ID = /^REC-[0-9a-f]{14}$/;
const NEEDS_NOTE = ['resolved', 'dismissed'];
const KEPT = 'The rule-based recommendation is unaffected.';
const AI_ERRORS = {
  disabled: `AI analysis is turned off on this server (AI_ENABLED, OLLAMA_URL, OLLAMA_MODEL). ${KEPT}`,
  unreachable: `The AI service (the "ai" container or pod) could not be reached, or the connection to it broke. Check that it is running and that AI_GATEWAY_URL points to it. ${KEPT}`,
  unauthorized: `The AI service refused this API's token. Give the api and ai services the same AI_SERVICE_TOKEN, then restart both. ${KEPT}`,
  rejected: `The AI service did not accept the request. Check that the api and ai images are from the same release. ${KEPT}`,
  offline: `Model server offline: the AI service cannot connect to Ollama. Start Ollama and check that OLLAMA_URL points to it (Kubernetes: the ollama pod must be Running). ${KEPT}`,
  model_missing: `Model missing: Ollama is running, but the model named in OLLAMA_MODEL is not installed there. Run "ollama pull <model>" on that server (the project uses qwen2.5:3b). ${KEPT}`,
  request_failed: `Request failed: the model server was reached, but this request did not succeed. The reason is in the AI service and Ollama logs, and in the Audit log. ${KEPT}`,
  bad_response: `Request failed: the model server's reply could not be read. Check that OLLAMA_URL is an Ollama server, version 0.5.0 or newer. ${KEPT}`,
  paused: `Model requests are paused for a short time after several failures in a row, including background analysis. Try again in a few minutes; the cause is in the AI service log. ${KEPT}`,
  model: `The model request failed and the AI service did not say why. Check that the current ai image is deployed; the Audit log may have more. ${KEPT}`,
  timeout: `The model did not answer in time. A CPU-only server can be slow, especially while it also analyses alerts. Try again later, or raise AI_TIMEOUT_S. ${KEPT}`,
  invalid: 'The model replied, but nothing in the reply passed the evidence checks, so none of it is shown.',
  old_service: 'The AI service does not support recommendations yet: deploy the new AI image.',
  lost: 'The last analysis did not finish (the API may have restarted). You can ask again.',
};
// the technical reason can name internal addresses, so only an administrator sees it (as on the AI Analysis page)
const isAdmin = (req) => !!(req.user && auth.can(req.user.role, 'admin'));
const explain = (kind, detail, admin) => (AI_ERRORS[kind] || AI_ERRORS.model) + (admin && detail ? ` Technical detail: ${detail}` : '');
const jobFor = (job, admin) => { if (!job || job.state !== 'failed') return job; const { detail, ...rest } = job; return { ...rest, error: explain(job.kind, detail, admin) }; };
const historyFor = (history, admin) => (admin ? history : history.map((x) => { if (!x.data || x.data.detail === undefined) return x; const { detail, ...data } = x.data; return { ...x, data }; }));
// One new connection each time (a pooled one to a restarted AI service fails). Not fetch(): it gives up after 300 s without response headers, whatever its signal says, and the gateway sends none until the model has finished.
function postJson(url, headers, body, timeoutMs, extraSignal) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const req = (u.protocol === 'https:' ? https : http).request(u, { method: 'POST', agent: false, headers: { ...headers, 'Content-Length': Buffer.byteLength(body) }, signal: extraSignal ? AbortSignal.any([AbortSignal.timeout(timeoutMs), extraSignal]) : AbortSignal.timeout(timeoutMs) }, (res) => {
      const parts = []; let size = 0;
      res.on('data', (d) => { size += d.length; if (size > 1000000) req.destroy(new Error('the reply is too large')); else parts.push(d); });
      res.on('error', reject);
      res.on('end', () => { let json = null; try { json = JSON.parse(Buffer.concat(parts).toString('utf8')); } catch { /* not JSON: reported by status */ } resolve({ status: res.statusCode, json }); });
    });
    req.on('error', reject); req.end(body);
  });
}
const GATEWAY_KINDS = ['disabled', 'offline', 'model_missing', 'request_failed', 'bad_response', 'paused', 'timeout', 'invalid', 'model'];
const MAX_ACTIVE_AI = 3;                      // analyses waiting per replica; the gateway itself runs AI_MAX_CONCURRENT model calls at a time
const GATEWAY_WAIT_MS = 600000;               // AI_TIMEOUT_S (240 s) with one retry, plus time queued behind another analysis
const JOB_LOST_MS = GATEWAY_WAIT_MS + 60000;  // a request with no outcome after this was lost (for example the API restarted)
/** the newest AI request and what became of it: null, or { job_id, state: 'running' | 'done' | 'failed', ... }. history is newest first */
function jobOf(history, now = Date.now()) {
  const asked = history.find((x) => x.action === 'ai_requested'); if (!asked) return null;
  const job = { job_id: asked.data.job_id, requested_by: asked.user, requested_ts: asked.ts };
  const done = history.find((x) => (x.action === 'ai_analysis' || x.action === 'ai_failed') && x.data.job_id === job.job_id);
  if (done) return done.action === 'ai_analysis' ? { ...job, state: 'done' } : { ...job, state: 'failed', kind: done.data.kind, detail: done.data.detail || '', error: explain(done.data.kind) };
  return now - Date.parse(asked.ts) > JOB_LOST_MS ? { ...job, state: 'failed', kind: 'lost', error: AI_ERRORS.lost } : { ...job, state: 'running' };
}
let activeAi = 0;

module.exports = (app, h) => {
  const overlay = (rec, st) => { const s = st.statuses.get(rec.id); const fresh = store.newSince(rec, s); return { status: s ? s.status : 'new', status_by: s ? s.user : '', status_ts: s ? s.ts : '', status_note: s ? s.note : '', new_evidence: fresh }; };
  const summary = (r, st) => ({ id: r.id, category: r.category, category_label: r.category_label, kind: r.kind, title: r.title, issue: r.issue, severity: r.severity, confidence: r.confidence, time_basis: r.time_basis, time_range: r.time_range, first_ts: r.first_ts, last_ts: r.last_ts, evidence_total: r.evidence_total,
    counts: r.blast.counts, scope: r.blast.scope, hosts: r.blast.known.hosts.map((x) => ({ id: x.id, name: x.name })), potential: r.blast.potential.hosts.map((x) => ({ id: x.id, name: x.name })), users: r.blast.known.users.map((x) => x.name), has_ai: st.analysed.has(r.id), ...(r.category === 'vulnerability' ? { cves: r.cves || [], exposure: r.exposure || 'unknown' } : {}), ...overlay(r, st) });

  app.get('/recommendations', ...h('read', async (req) => {
    const [data, st] = await Promise.all([collect.get(String(req.query.range || '7d'), { fresh: req.query.fresh === '1' }), store.statuses()]);
    const present = new Set(data.items.map((r) => r.id));
    // something a person was working on (or closed) that the current data no longer produces must not just vanish
    const gone = [...st.statuses.entries()].filter(([id, s]) => !present.has(id) && s.status !== 'new' && s.snapshot && s.snapshot.title).map(([id, s]) => ({ id, title: M.clip(s.snapshot.title, 160), category: s.snapshot.category || '', category_label: M.CATEGORIES[s.snapshot.category] || '', severity: s.snapshot.severity || '', status: s.status, status_by: s.user, status_ts: s.ts, status_note: s.note })).slice(0, 100);
    return { range: data.range, window: data.window, generated: data.generated, items: data.items.map((r) => summary(r, st)), gone, coverage: data.coverage, notes: data.notes, categories: M.CATEGORIES, status_store: { available: st.available, reason: st.reason } };
  }));

  async function find(range, id) {
    if (!ID.test(id)) return null;
    // the listed items first; then as far down as the Slack notifier reads (a link from a message may point below the list); then read again
    const deep = collect.DEEP_PER_CATEGORY;
    for (const how of [{}, { perCategory: deep }, { perCategory: deep, fresh: true }]) {
      const data = await collect.get(range, how); const rec = data.items.find((r) => r.id === id);
      if (rec) return { data, rec };
    }
    return null;
  }
  const notFound = { __status: 404, error: 'this recommendation is not produced by the current data for this time range; it may have been fixed, or try a longer range', code: 'not_current' };

  app.get('/recommendations/item', ...h('read', async (req) => {
    const id = String(req.query.id || ''); const range = String(req.query.range || '7d');
    const st = await store.statuses(); let history = []; let historyError = '';
    if (st.available && ID.test(id)) { try { history = await store.history(id); } catch { historyError = 'The history could not be read.'; } }
    const hit = await find(range, id);
    if (!hit) return { ...notFound, history: historyFor(history, isAdmin(req)) };
    const { rec, data } = hit;
    const targets = rec.actions.map((a) => a.target); let existing = []; let existingError = '';
    if (targets.length) { try { existing = await ch.query('SELECT action_id, action, target, status, requested_by, toString(updated_ts) AS updated_at FROM siem.response_actions FINAL WHERE target IN {t:Array(String)} ORDER BY updated_ts DESC LIMIT 30', { t: targets }); } catch { existingError = 'Existing response actions could not be read.'; } }
    let findings = null;
    if (rec.category === 'vulnerability') {
      // the findings behind a vulnerable package, read from the same stored records the Vulnerabilities page uses
      try { findings = await VF.read(rec.key, ch, { listeners: await ports.listeners({}).catch(() => null), attrs: (await attrs.all().catch(() => ({ map: new Map() }))).map }); }
      catch (e) { console.error('recommendations: findings:', String(e.message).slice(0, 200)); findings = { rows: [], total: 0, limited: false, error: 'The findings behind this recommendation could not be read.' }; }
    }
    const saved = history.find((x) => x.action === 'ai_analysis'); const evidenceNow = ai.buildEvidence(rec);
    return { ...rec, ...(findings ? { findings } : {}), ...overlay(rec, st), range: data.range, window: data.window, generated: data.generated, coverage: data.coverage.filter((c) => c.state !== 'ok'), history: historyFor(history, isAdmin(req)), history_error: historyError,
      ai: saved ? { ...saved.data, ts: saved.ts, user: saved.user, stale: saved.data.evidence_hash !== evidenceNow.hash } : null, ai_job: jobFor(jobOf(history), isAdmin(req)),
      response: { offered: rec.actions.map((a) => ({ ...a, ...(response.CATALOG[a.action] ? { label: response.CATALOG[a.action].label, impact: response.CATALOG[a.action].impact, help: response.CATALOG[a.action].help } : {}) })), existing: existing.map((x) => ({ ...x, updated_ts: M.iso(x.updated_at) })).filter((x) => rec.actions.some((a) => a.action === x.action && a.target === x.target)), existing_error: existingError },
      status_store: { available: st.available, reason: st.reason },
      can: { triage: auth.can(req.user.role, 'triage'), ai: auth.can(req.user.role, 'ai'), respond: auth.can(req.user.role, 'respond') }, ai_enabled: aiEnabled() };
  }));

  app.post('/recommendations/status', ...h('triage', async (req) => {
    const b = req.body || {}; const status = String(b.status || ''); const note = String(b.note || '').trim().slice(0, 1000); const id = String(b.id || '');
    if (!M.STATUSES.includes(status)) return { __status: 400, error: 'status must be new, in_progress, resolved or dismissed' };
    if (b.confirm !== true) return { __status: 400, error: 'the change was not confirmed' };
    if (NEEDS_NOTE.includes(status) && note.length < 5) return { __status: 400, error: 'a note of at least 5 characters is required to resolve or dismiss' };
    if (!ID.test(id)) return { __status: 400, error: 'id is not valid' };
    const hit = await find(String(b.range || '7d'), id); const st = await store.statuses();
    if (!st.available) return { __status: 503, error: st.reason };
    const before = st.statuses.get(id);
    if (!hit && !before) return notFound;
    const snapshot = hit ? store.snapshotOf(hit.rec) : before.snapshot;      // a closed item that is no longer detected can still be updated
    try { await store.add(req, id, 'status', { status, note, data: snapshot }); }
    catch (e) { if (e.unavailable) return { __status: 503, error: e.message }; throw e; }
    audit.log(req, 'recommendation.status', id, `${before ? before.status : 'new'} -> ${status}: ${String(snapshot.title || '').slice(0, 120)}${note ? ' | note: ' + note : ''}`);
    return { ok: true, status };
  }));

  // The model can take minutes on CPU, longer than a web proxy keeps a request open. So the request is recorded and answered at once, the model is asked in the background,
  // and the outcome is written to the history, where ANY API replica can see it. The console asks /recommendations/ai-job until it is there.
  // Without the history table there is nowhere to keep it, so the answer is returned on the same request instead.
  app.post('/recommendations/analyze', ...h('ai', async (req) => {
    const b = req.body || {}; const hit = await find(String(b.range || '7d'), String(b.id || ''));
    if (!hit) return notFound;
    const { rec, data } = hit;
    if (!aiEnabled()) return { status: 'error', kind: 'disabled', error: AI_ERRORS.disabled };
    const st = await store.statuses();
    if (st.available) {
      const current = jobOf(await store.history(rec.id));
      if (current && current.state === 'running') return { status: 'running', job_id: current.job_id, already: true };       // never two model calls for the same item
    }
    if (activeAi >= MAX_ACTIVE_AI) return { __status: 429, error: 'other AI analyses are already running; try again in a few minutes' };
    const evidence = ai.buildEvidence(rec); const jobId = crypto.randomUUID();
    if (st.available) {
      let stored = true;
      try { await store.add(req, rec.id, 'ai_requested', { data: { job_id: jobId } }); } catch (e) { if (!e.unavailable) throw e; stored = false; }
      if (stored) {
        activeAi++;
        runAnalysis(req, rec, data, evidence, jobId).catch(async (e) => {
          console.error('recommendation analysis failed:', String(e.message).slice(0, 300));
          await store.add(req, rec.id, 'ai_failed', { data: { job_id: jobId, kind: 'model' } }).catch(() => {});
        }).finally(() => { activeAi--; });
        return { status: 'running', job_id: jobId };
      }
    }
    activeAi++;
    try { return await runAnalysis(req, rec, data, evidence, jobId); } finally { activeAi--; }
  }));

  app.get('/recommendations/ai-job', ...h('read', async (req) => {
    const id = String(req.query.id || ''); if (!ID.test(id)) return { __status: 400, error: 'id is not valid' };
    const st = await store.statuses(); if (!st.available) return { __status: 503, error: st.reason };
    return { job: jobFor(jobOf(await store.history(id)), isAdmin(req)) };
  }));

  /** asks the gateway, applies the API's own check, records the outcome (history and audit log) and returns it */
  async function runAnalysis(req, rec, data, evidence, jobId) {
    const fail = async (kind, detail) => {
      audit.log(req, 'recommendation.ai', rec.id, `${kind}${detail ? ': ' + String(detail).slice(0, 200) : ''}`, 'failed');
      const why = M.clip(detail, 300);
      await store.add(req, rec.id, 'ai_failed', { data: { job_id: jobId, kind, detail: why } }).catch(() => {});
      return { status: 'error', kind, error: explain(kind, why, isAdmin(req)) };
    };
    let r;
    try { r = await postJson(GW() + '/v1/recommendation', { 'X-Service-Token': TOKEN(), 'Content-Type': 'application/json' }, JSON.stringify({ evidence: evidence.text, refs: evidence.refs }), GATEWAY_WAIT_MS); }
    catch (e) { return e.name === 'TimeoutError' || e.name === 'AbortError' ? fail('timeout', `no reply from the AI service within ${GATEWAY_WAIT_MS / 1000} s`) : fail('unreachable', e.code ? `${e.code}: ${e.message}` : e.message); }
    const j = r.json || {}; const said = j.error || (typeof j.detail === 'string' ? j.detail : '') || `the AI service answered HTTP ${r.status}`;
    if (r.status === 404) return fail('old_service', said);
    if (r.status === 401) return fail('unauthorized', said);
    if (j.status !== 'ok') return fail(GATEWAY_KINDS.includes(j.kind) ? j.kind : r.status === 503 ? 'disabled' : 'rejected', said);
    const checked = ai.dropForeignHosts(j.result, data.hostNames, evidence.text);
    const value = checked.value;
    if (!value.hypotheses.length && !value.potential_impact.length && !value.checks.length) return fail('invalid', 'every statement was removed');
    const result = { job_id: jobId, result: value, dropped: [...(j.dropped || []), ...checked.dropped].slice(0, 20), model: M.clip(j.model, 80), model_digest: M.clip(j.model_digest, 20), duration_ms: Number(j.duration_ms) || 0, redactions: Number(j.redactions) || 0, evidence_hash: evidence.hash, evidence_lines: evidence.lines };
    let saved = true; let saveNote = '';
    try { await store.add(req, rec.id, 'ai_analysis', { data: result }); } catch (e) { if (!e.unavailable) throw e; saved = false; saveNote = 'Not saved: ' + e.message; }
    audit.log(req, 'recommendation.ai', rec.id, `model ${result.model}${result.model_digest ? ' (' + result.model_digest + ')' : ''}, ${value.hypotheses.length} hypothesis(es), ${result.dropped.length} statement(s) removed, ${Math.round(result.duration_ms / 1000)} s${saved ? '' : ', not saved'}`);
    return { status: 'ok', saved, save_note: saveNote, ai: { ...result, ts: new Date().toISOString(), user: req.user.name, stale: false } };
  }

  app.post('/recommendations/response', ...h('respond', async (req) => {
    const b = req.body || {}; const hit = await find(String(b.range || '7d'), String(b.id || ''));
    if (!hit) return notFound;
    const offered = hit.rec.actions.find((a) => a.action === b.action && a.target === b.target);
    if (!offered) return { __status: 400, error: 'this action is not offered for this recommendation: the target must come from its evidence' };
    // the same checks, four-eyes approval and audit entry as a request made on the Response actions page; nothing is executed
    const out = await response.requestAction(req, { action: offered.action, target: offered.target, reason: String(b.reason || ''), confirm: b.confirm, asset_id: offered.asset_id, incident_id: offered.incident_id });
    if (out.__status) return out;
    let linked = true; let linkNote = '';
    try { await store.add(req, hit.rec.id, 'response_request', { note: String(b.reason || '').trim(), data: { action_id: out.action_id, action: offered.action, target: offered.target } }); }
    catch (e) { if (!e.unavailable) throw e; linked = false; linkNote = 'The request was recorded and audited, but it could not be linked to this recommendation: ' + e.message; }
    audit.log(req, 'recommendation.response_request', hit.rec.id, `${out.action_id} ${offered.action} ${offered.target}`);
    collect.clearCache();
    return { ...out, linked, link_note: linkNote };
  }));
};
module.exports.jobOf = jobOf;
module.exports.postJson = postJson;
Object.assign(module.exports, { explain, jobFor, historyFor, isAdmin, GATEWAY_KINDS });
