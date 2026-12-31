'use strict';
// Optional model guidance on one finding (vulnerability, configuration, file change, configuration risk) and the check of the model server.
// It reuses the Recommendations history (siem.recommendation_actions) for persistence, the same error wording and the audit trail, and adds what makes it automatic and reliable:
//   * automatic: the panel asks as soon as the model is ready; the server decides (plan) whether to reuse, wait, back off or start, so a page load can never start a second job
//   * dedupe: one job per finding at a time; a result for the same EVIDENCE VERSION younger than the TTL is reused; a changed version or an expired result is regenerated
//   * persisted: queued / generating / done / failed survive a refresh or leaving the page. Without the history table the same states are kept in memory (per API process) and the page says so
//   * bounded: each attempt has a hard time limit, transient errors are retried with backoff (at most `maxAttempts`), a heartbeat per attempt lets a dead job be recognised quickly, and a job can be cancelled
// The model receives only the numbered evidence lines the page shows, after the gateway's own redaction. Its answer is text: it never changes a finding, severity, status, score or host.
const crypto = require('crypto');
const audit = require('./audit');
const M = require('./recommend/model');
const store = require('./recommend/store');
const rec = require('./routes/recommendations');
const ai = require('./recommend/aievidence');

const GW = () => (process.env.AI_GATEWAY_URL || 'http://ai:8090').replace(/\/$/, '');
const TOKEN = () => process.env.AI_SERVICE_TOKEN || '';
const enabled = () => String(process.env.AI_ENABLED ?? 'true').toLowerCase() !== 'false';
const num = (name, dflt, lo, hi) => { const v = Number(process.env[name]); return Number.isFinite(v) && v >= lo && v <= hi ? v : dflt; };
const MAX_CHARS = 7000;
const KEPT = 'The verified data and the steps on this page are unaffected.';
const say = (kind, detail, admin) => EXTRA[kind] ? EXTRA[kind] + (admin && detail ? ` Technical detail: ${detail}` : '') : rec.explain(kind, detail, admin).replace('The rule-based recommendation is unaffected.', KEPT);
const EXTRA = {
  rate_limited: `The AI service is busy or rate limited. It is retried automatically with a delay. ${KEPT}`,
  cancelled: `The request was cancelled. You can ask again. ${KEPT}`,
  lost: 'The last request did not finish (the API may have restarted). It can be asked again.',
  invalid: `The model replied, but the reply was malformed or nothing in it passed the evidence checks, so none of it is shown. Retrying may give a usable answer. ${KEPT}`,
  no_evidence: `There is no evidence to ground a suggestion on, so none is requested. ${KEPT}`,
};

// ------------------------------------------------------------------ policy (tunable by environment; tests override it)
const POLICY = {
  get ttlMs() { return num('AI_GUIDANCE_TTL_H', 168, 1, 8760) * 3600000; },                    // a result is reused for this long when the evidence is unchanged
  get attemptMs() { return num('AI_GUIDANCE_ATTEMPT_S', 300, 5, 900) * 1000; },                // hard limit of ONE model request (the gateway's own AI_TIMEOUT_S is 240 s by default)
  maxAttempts: 3, timeoutAttempts: 2,                                                         // transient errors: up to 3 attempts; a timeout (expensive) only 2
  backoffMs: [5000, 20000],                                                                   // wait before attempt 2 and 3
  autoRetryMs: 600000, maxAutoFailures: 3,                                                    // after a failed job the PAGE does not start another for 10 min, and never after 3 in a row (a person can still ask)
  heartbeatGraceMs: 90000, maxParallel: 2,
};
const TRANSIENT = ['unreachable', 'request_failed', 'timeout', 'rate_limited', 'model'];       // retried inside a job
const AUTO_RETRY = ['unreachable', 'request_failed', 'timeout', 'rate_limited', 'model', 'paused', 'lost', 'invalid', 'bad_response'];   // the page may try again later on its own
const KIND_STATE = { disabled: 'unavailable', offline: 'unavailable', model_missing: 'unavailable', unauthorized: 'unavailable', old_service: 'unavailable', unreachable: 'unavailable', paused: 'unavailable', timeout: 'timeout', rate_limited: 'rate_limited', invalid: 'invalid', bad_response: 'invalid', cancelled: 'cancelled' };
const stateOfKind = (k) => KIND_STATE[k] || 'failed';

// ------------------------------------------------------------------ evidence
/** facts: [{ ref, label, value, volatile? }] -> what the model gets. A `volatile` fact (for example a "last checked" time) is shown to the model but left out of the VERSION hash, so a routine re-scan does not make a saved result "out of date" */
function evidenceOf(subject, facts, unknown) {
  const lines = facts.slice(0, 30).map((f) => ({ ref: f.ref, text: M.clip(`${f.label}: ${f.value}`, 260), volatile: !!f.volatile }));
  const doc = { subject: M.clip(subject, 200), evidence: lines.map(({ ref, text }) => ({ ref, text })), not_known: (unknown || []).slice(0, 8).map((x) => M.clip(x, 220)) };
  let text = JSON.stringify(doc); let kept = lines;
  while (text.length > MAX_CHARS && doc.evidence.length > 3) { doc.evidence.pop(); kept = kept.slice(0, -1); doc.shortened = 'Some evidence lines were left out to fit. The list is not complete.'; text = JSON.stringify(doc); }
  const stable = JSON.stringify({ s: doc.subject, e: kept.filter((l) => !l.volatile).map((l) => [l.ref, l.text]), u: doc.not_known });
  return { text, lines: doc.evidence, refs: doc.evidence.map((l) => l.ref), hash: crypto.createHash('sha256').update(stable).digest('hex').slice(0, 16), version_note: 'The version covers every evidence line except times that change on each scan.' };
}

// ------------------------------------------------------------------ persistence: the history table, with an in-memory fallback so the panel works (and survives a refresh) without migration 024
const mem = new Map();           // subject -> [events newest first]; only what could not be stored
const MEM_MAX = 200;
function memAdd(subject, row) { const list = mem.get(subject) || []; list.unshift({ event_id: row.event_id, ts: new Date().toISOString(), user: row.user, role: row.role, action: row.action, status: '', note: '', data: JSON.parse(row.data || '{}') }); mem.set(subject, list.slice(0, 40)); if (mem.size > MEM_MAX) mem.delete(mem.keys().next().value); }
/** -> { history, persisted, reason } */
async function load(subject) {
  let hist = []; let persisted = true; let reason = '';
  try { hist = await store.history(subject); } catch (e) { persisted = false; reason = store.reasonOf(e); }
  const extra = mem.get(subject) || [];
  const merged = [...hist, ...extra.filter((x) => !hist.some((y) => y.event_id === x.event_id))].sort((a, b) => (a.ts < b.ts ? 1 : a.ts > b.ts ? -1 : 0));
  return { history: merged, persisted: persisted && !extra.length, reason: persisted ? (extra.length ? 'Some states could not be stored and are kept in memory only.' : '') : reason };
}
async function record(req, subject, action, data) {
  try { await store.add(req, subject, action, { data }); }
  catch (e) { if (!e.unavailable) { console.error('ai-guidance: could not record', action, String(e.message).slice(0, 160)); } memAdd(subject, { event_id: crypto.randomUUID(), user: req.user.name, role: req.user.role, action, data: JSON.stringify(data) }); }
}

// ------------------------------------------------------------------ job state and the plan (pure)
const ts = (x) => Date.parse(x.ts) || 0;
/** newest request of this subject -> { job_id, state: running|done|failed, phase: queued|generating, kind?, attempt, evidence_hash, started, last } */
function jobOf(history, now = Date.now(), policy = POLICY) {
  const asked = history.find((x) => x.action === 'ai_requested'); if (!asked) return null;
  const id = asked.data.job_id; const mine = history.filter((x) => x.data && x.data.job_id === id);
  const job = { job_id: id, requested_by: asked.user, requested_ts: asked.ts, evidence_hash: asked.data.evidence_hash || '', attempt: 0, phase: 'queued' };
  for (const e of mine) { if (e.action === 'ai_started') job.phase = 'generating'; if (e.action === 'ai_attempt') { job.phase = 'generating'; job.attempt = Math.max(job.attempt, Number(e.data.attempt) || 0); } }
  const done = mine.find((x) => x.action === 'ai_analysis' || x.action === 'ai_failed');
  if (done) return done.action === 'ai_analysis' ? { ...job, state: 'done', finished_ts: done.ts } : { ...job, state: 'failed', kind: done.data.kind || 'model', detail: done.data.detail || '', attempt: Number(done.data.attempt) || job.attempt, finished_ts: done.ts };
  const last = Math.max(...mine.map(ts));
  const limit = job.phase === 'queued' ? policy.attemptMs * policy.timeoutAttempts + policy.heartbeatGraceMs : policy.attemptMs + policy.heartbeatGraceMs;    // every attempt writes a heartbeat; silence for longer than one attempt means the job died
  return now - last > limit ? { ...job, state: 'failed', kind: 'lost', detail: '', finished_ts: new Date(last + limit).toISOString() } : { ...job, state: 'running' };
}
/** what the panel should show and whether the page may start work on its own. Never throws; the server is the only authority (the browser just follows `auto`). */
function plan(history, evidenceHash, now = Date.now(), policy = POLICY) {
  const saved = history.find((x) => x.action === 'ai_analysis');
  const job = jobOf(history, now, policy);
  const age = saved ? now - ts(saved) : Infinity;
  const same = !!saved && saved.data.evidence_hash === evidenceHash;
  const fresh = same && age < policy.ttlMs;
  const stale_reason = !saved ? '' : !same ? 'evidence_changed' : age >= policy.ttlMs ? 'expired' : '';
  const out = (action, state, extra = {}) => ({ action, state, fresh, stale_reason, ttl_h: Math.round(policy.ttlMs / 3600000), saved_at: saved ? saved.ts : '', ...extra });
  if (job && job.state === 'running') return out('wait', job.phase === 'queued' ? 'queued' : 'generating', { job });
  if (fresh) return out('reuse', 'completed');
  // failures of THIS evidence version since the last success
  const since = saved ? ts(saved) : 0;
  const fails = history.filter((x) => x.action === 'ai_failed' && ts(x) > since && (x.data.evidence_hash || evidenceHash) === evidenceHash && x.data.kind !== 'cancelled');
  if (job && job.state === 'failed' && job.kind === 'lost' && job.evidence_hash === evidenceHash && ts({ ts: job.finished_ts }) > since) fails.unshift({ ts: job.finished_ts, data: { kind: 'lost', evidence_hash: evidenceHash } });
  const lastFail = fails[0];
  if (lastFail) {
    const kind = lastFail.data.kind || 'model'; const retryAt = ts(lastFail) + policy.autoRetryMs;
    if (!AUTO_RETRY.includes(kind)) return out('blocked', stateOfKind(kind), { kind, reason: 'permanent', job });
    if (fails.length >= policy.maxAutoFailures) return out('blocked', stateOfKind(kind), { kind, reason: 'too_many_failures', job });
    if (now < retryAt) return out('backoff', stateOfKind(kind), { kind, retry_at: new Date(retryAt).toISOString(), job });
  }
  return out('start', 'idle', { job });
}

// ------------------------------------------------------------------ result validation (the browser also checks before it renders)
const clean = (v, n) => String(v === undefined || v === null ? '' : v).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, ' ').trim().slice(0, n);
/** -> a safe result or null. Shape and sizes only; the gateway has already checked the content against the evidence */
function sanitizeResult(v) {
  if (!v || typeof v !== 'object') return null;
  const steps = Array.isArray(v.steps) ? v.steps.filter((s) => s && typeof s === 'object' && typeof s.text === 'string' && s.text.trim()).slice(0, 20).map((s) => ({ ...s, text: clean(s.text, 800), refs: Array.isArray(s.refs) ? s.refs.filter((r) => typeof r === 'string' && /^E\d{1,3}$/.test(r)).slice(0, 8) : [], phase: typeof s.phase === 'string' ? clean(s.phase, 20) : '' })) : null;
  if (steps === null || (typeof v.explanation !== 'string' && !steps.length)) return null;
  const out = { explanation: clean(v.explanation, 4000), uncertainty: clean(v.uncertainty, 1500), steps, missing_context: (Array.isArray(v.missing_context) ? v.missing_context : []).filter((x) => typeof x === 'string').slice(0, 10).map((x) => clean(x, 400)) };
  return out.explanation || out.steps.length ? out : null;
}

const jobText = (job, admin) => (job && job.state === 'failed' ? { ...stripDetail(job), error: say(job.kind, job.detail, admin), ai_state: stateOfKind(job.kind) } : job ? stripDetail(job) : job);
const stripDetail = (j) => { const { detail, ...rest } = j; return rest; };

// ------------------------------------------------------------------ running a job
const inflight = new Map();          // subject -> { job_id, ctl: AbortController }
let slots = 0; const waiters = [];
const slot = (ctl) => new Promise((resolve, reject) => {
  const take = () => { slots++; resolve(); };
  if (slots < POLICY.maxParallel) return take();
  const w = { take, reject }; waiters.push(w);
  ctl.signal.addEventListener('abort', () => { const i = waiters.indexOf(w); if (i >= 0) { waiters.splice(i, 1); reject(new Error('cancelled')); } }, { once: true });
});
const release = () => { slots--; const w = waiters.shift(); if (w) w.take(); };
const sleep = (ms, ctl) => new Promise((resolve) => { const t = setTimeout(resolve, ms); ctl.signal.addEventListener('abort', () => { clearTimeout(t); resolve(); }, { once: true }); });
const logd = (o) => console.log(JSON.stringify({ svc: 'api', component: 'ai-guidance', ...o }));      // ids, states, kinds and times only: never evidence, prompts or answers

function classify(e, r) {
  if (e) return e.name === 'TimeoutError' || e.name === 'AbortError' ? ['timeout', 'no reply from the AI service in time'] : ['unreachable', e.code ? `${e.code}: ${e.message}` : e.message];
  const j = r.json || {}; const said = j.error || (typeof j.detail === 'string' ? j.detail : '') || `the AI service answered HTTP ${r.status}`;
  if (r.status === 404) return ['old_service', said]; if (r.status === 401) return ['unauthorized', said]; if (r.status === 429) return ['rate_limited', said];
  if (j.status !== 'ok') return [rec.GATEWAY_KINDS.includes(j.kind) ? j.kind : r.status === 503 ? 'disabled' : r.status === 502 || r.status === 504 ? 'request_failed' : 'rejected', said];
  return null;
}

async function run(req, subjectId, kind, evidence, hostNames, jobId, ctl) {
  const t0 = Date.now(); let attempt = 0; let outcome;
  const finish = async (k, detail) => {
    if (ctl.recorded) return { status: 'error', kind: 'cancelled', error: say('cancelled', '', false) };        // cancel() already wrote it
    const why = M.clip(detail, 300);
    audit.log(req, `${kind}.ai`, subjectId, `${k}${why ? ': ' + why : ''}`, 'failed');
    await record(req, subjectId, 'ai_failed', { job_id: jobId, kind: k, detail: why, attempt, evidence_hash: evidence.hash });
    logd({ event: 'failed', subject: subjectId, job_id: jobId, kind: k, attempts: attempt, ms: Date.now() - t0 });
    return { status: 'error', kind: k, error: say(k, why, rec.isAdmin(req)) };
  };
  try { await slot(ctl); } catch { return finish('cancelled', 'cancelled while waiting for a free slot'); }
  try {
    await record(req, subjectId, 'ai_started', { job_id: jobId, evidence_hash: evidence.hash });
    const limit = POLICY.maxAttempts;
    for (;;) {
      if (ctl.signal.aborted) return finish('cancelled', 'cancelled');
      attempt++;
      await record(req, subjectId, 'ai_attempt', { job_id: jobId, attempt, evidence_hash: evidence.hash });           // heartbeat: a job with no event for longer than one attempt is recognised as dead
      const a0 = Date.now(); let r = null; let err = null;
      try { r = await rec.postJson(GW() + '/v1/guidance', { 'X-Service-Token': TOKEN(), 'Content-Type': 'application/json' }, JSON.stringify({ kind, evidence: evidence.text, refs: evidence.refs }), POLICY.attemptMs, ctl.signal); }
      catch (e) { err = e; }
      if (ctl.signal.aborted) return finish('cancelled', 'cancelled');
      const bad = classify(err, r);
      logd({ event: 'attempt', subject: subjectId, job_id: jobId, attempt, ok: !bad, kind: bad ? bad[0] : '', http: r ? r.status : 0, ms: Date.now() - a0 });
      if (bad) {
        const [k, detail] = bad; const max = k === 'timeout' ? POLICY.timeoutAttempts : limit;
        if (TRANSIENT.includes(k) && attempt < max) { const ra = r && r.json && Number(r.json.retry_after); await sleep(Math.min(Math.max(POLICY.backoffMs[Math.min(attempt - 1, POLICY.backoffMs.length - 1)], Number.isFinite(ra) ? ra * 1000 : 0), 60000), ctl); continue; }
        return finish(k, detail);
      }
      const j = r.json; const v = j.result || {};
      // the API's own last check: a sentence naming a host of this platform that the evidence does not contain is removed
      const checked = ai.dropForeignHosts({ summary: v.explanation || '', uncertainty: v.uncertainty || '', hypotheses: Array.isArray(v.steps) ? v.steps : [], potential_impact: [], checks: Array.isArray(v.missing_context) ? v.missing_context : [] }, hostNames, evidence.text);
      const value = sanitizeResult({ explanation: checked.value.summary, uncertainty: checked.value.uncertainty, steps: checked.value.hypotheses, missing_context: checked.value.checks });
      if (!value) return finish('invalid', 'the reply was empty, malformed, or every statement was removed');
      const result = { job_id: jobId, result: value, dropped: [...(Array.isArray(j.dropped) ? j.dropped : []), ...checked.dropped].map((x) => clean(x, 300)).slice(0, 20), model: M.clip(j.model, 80), model_digest: M.clip(j.model_digest, 20), duration_ms: Number(j.duration_ms) || 0,
        evidence_hash: evidence.hash, evidence_lines: evidence.lines, prompt_version: M.clip(j.prompt_version, 40), attempts: attempt, disclaimer: M.clip(j.disclaimer, 300) };
      await record(req, subjectId, 'ai_analysis', result);
      audit.log(req, `${kind}.ai`, subjectId, `model ${result.model}, ${value.steps.length} step(s), ${result.dropped.length} statement(s) removed, ${attempt} attempt(s)`);
      logd({ event: 'done', subject: subjectId, job_id: jobId, attempts: attempt, ms: Date.now() - t0, model: result.model });
      outcome = { status: 'ok', saved: true, ai: { ...result, ts: new Date().toISOString(), user: req.user.name, stale: false } };
      return outcome;
    }
  } finally { release(); }
}

/** requests (newest first) that have no outcome and whose process is still alive (an event within one attempt). A dead request must never make a new one stand down. */
function liveRequests(history, now = Date.now(), policy = POLICY) {
  return history.filter((x) => x.action === 'ai_requested' && !history.some((d) => d.data && d.data.job_id === x.data.job_id && (d.action === 'ai_analysis' || d.action === 'ai_failed'))
    && now - Math.max(...history.filter((d) => d.data && d.data.job_id === x.data.job_id).map(ts)) <= policy.attemptMs * policy.timeoutAttempts + policy.heartbeatGraceMs);
}

/** the automatic entry point (also behind the manual button). body: { auto: true } from the page's own request, { force: true } from "Generate again".
 *  -> { status: 'ok', reused } | { status: 'running', job_id, phase } | { status: 'wait'|'blocked', state, ... } (nothing started) | { status: 'error', kind } */
async function start(req, subjectId, kind, evidence, hostNames) {
  const body = req.body || {}; const auto = body.auto === true; const force = body.force === true;
  if (!enabled()) return { status: 'error', kind: 'disabled', error: say('disabled', '', false) };
  if (!evidence || !evidence.lines || !evidence.lines.length) return { status: 'blocked', state: 'failed', kind: 'no_evidence', error: say('no_evidence', '', false) };
  const known = inflight.get(subjectId);
  if (known) return { status: 'running', job_id: known.job_id || '', phase: known.job_id ? 'generating' : 'queued', already: true };           // same finding, same process: never two at once
  // reserve the subject BEFORE the first await, so two requests arriving together cannot both pass the check above
  const ctl = new AbortController(); const jobId = crypto.randomUUID(); const mine = { job_id: '', ctl, evidence_hash: evidence.hash };
  inflight.set(subjectId, mine);
  let launched = false;
  try {
    const { history, persisted, reason } = await load(subjectId);
    const p = plan(history, evidence.hash);
    if (p.action === 'wait') return { status: 'running', job_id: p.job.job_id, phase: p.job.phase, already: true };
    if (p.action === 'reuse' && !force) { const saved = history.find((x) => x.action === 'ai_analysis'); return { status: 'ok', reused: true, ai: { ...saved.data, ts: saved.ts, user: saved.user, stale: false } }; }
    if (auto && (p.action === 'blocked' || p.action === 'backoff')) return { status: p.action, state: p.state, kind: p.kind, retry_at: p.retry_at || '', reason: p.reason || 'backoff', error: say(p.kind, '', false) };
    mine.job_id = jobId;
    await record(req, subjectId, 'ai_requested', { job_id: jobId, evidence_hash: evidence.hash, auto, force });
    // two replicas can both get here: the older live request wins, the other stands down (a dead request never counts)
    const after = await load(subjectId); const oldest = liveRequests(after.history).pop();
    if (oldest && oldest.data.job_id !== jobId) { await record(req, subjectId, 'ai_failed', { job_id: jobId, kind: 'cancelled', detail: 'another request for this finding was already running', evidence_hash: evidence.hash }); return { status: 'running', job_id: oldest.data.job_id, phase: 'generating', already: true }; }
    launched = true;
    run(req, subjectId, kind, evidence, hostNames, jobId, ctl).catch(async (e) => { console.error(`${kind} guidance crashed:`, String(e.message).slice(0, 300)); await record(req, subjectId, 'ai_failed', { job_id: jobId, kind: 'model', detail: 'internal error', evidence_hash: evidence.hash }).catch(() => {}); })
      .finally(() => { if (inflight.get(subjectId) === mine) inflight.delete(subjectId); });
    logd({ event: 'queued', subject: subjectId, job_id: jobId, auto, force, persisted, evidence_hash: evidence.hash });
    return { status: 'running', job_id: jobId, phase: 'queued', persisted, save_note: persisted ? '' : `Results are kept in memory only until this API restarts: ${reason}` };
  } finally { if (!launched && inflight.get(subjectId) === mine) inflight.delete(subjectId); }
}

/** stops the running job of this subject (this process), or marks a job that no process is running as cancelled */
async function cancel(req, subjectId) {
  const known = inflight.get(subjectId);
  if (known) { known.ctl.recorded = true; known.ctl.abort(); await record(req, subjectId, 'ai_failed', { job_id: known.job_id, kind: 'cancelled', detail: 'cancelled by a person', evidence_hash: known.evidence_hash }); logd({ event: 'cancelled', subject: subjectId, job_id: known.job_id }); return { status: 'cancelled', job_id: known.job_id }; }
  const { history } = await load(subjectId); const job = jobOf(history);
  if (job && job.state === 'running') { await record(req, subjectId, 'ai_failed', { job_id: job.job_id, kind: 'cancelled', detail: 'cancelled by a person', evidence_hash: job.evidence_hash }); return { status: 'cancelled', job_id: job.job_id }; }
  return { status: 'idle' };
}

/** for a background reader (the Slack alert): is there a fresh saved suggestion for exactly this evidence version, and if not, what would the plan do? */
async function peek(subjectId, evidenceHash) {
  const { history } = await load(subjectId); const p = plan(history, evidenceHash); const saved = history.find((x) => x.action === 'ai_analysis');
  return { plan: p, saved: saved && p.fresh ? { ...saved.data, ts: saved.ts } : null };
}

/** what the page shows about the AI part of one subject */
async function view(subjectId, evidence, req) {
  const { history, persisted, reason } = await load(subjectId); const admin = rec.isAdmin(req);
  const p = plan(history, evidence.hash); const saved = history.find((x) => x.action === 'ai_analysis'); const job = jobOf(history);
  const auto = { eligible: p.action === 'start' && enabled() && auth_can(req), why: p.action === 'start' ? '' : p.action === 'reuse' ? 'a recent result for this evidence exists' : p.action === 'wait' ? 'a request is already running' : p.action === 'backoff' ? 'waiting before trying again' : 'stopped after repeated or permanent failures', retry_at: p.retry_at || '' };
  return { ai_enabled: enabled(), saveable: persisted, save_note: persisted ? '' : `Results are kept in memory only until this API restarts. ${reason}`.trim(), ai_history_error: '', ai_job: jobText(job, admin),
    ai_state: { state: p.state, action: p.action, fresh: p.fresh, stale_reason: p.stale_reason, ttl_h: p.ttl_h, saved_at: p.saved_at, kind: p.kind || '', error: p.kind ? say(p.kind, '', admin) : '', auto, now: new Date().toISOString(),
      policy: { attempt_s: POLICY.attemptMs / 1000, max_attempts: POLICY.maxAttempts, retry_after_s: POLICY.autoRetryMs / 1000 } },
    ai: saved ? { ...saved.data, ts: saved.ts, user: saved.user, stale: !p.fresh } : null, ai_history: rec.historyFor(history.filter((x) => String(x.action).startsWith('ai_')), admin).slice(0, 20) };
}
const auth_can = (req) => { try { return require('./auth').can(req.user.role, 'ai'); } catch { return false; } };

async function job(subjectId, req) {
  const { history, persisted, reason } = await load(subjectId); const admin = rec.isAdmin(req);
  const j = jobOf(history);
  return { job: jobText(j, admin), persisted, save_note: persisted ? '' : reason, state: j ? (j.state === 'running' ? (j.phase === 'queued' ? 'queued' : 'generating') : j.state === 'done' ? 'completed' : stateOfKind(j.kind)) : 'idle' };
}

const MODEL_STATE = {
  ready: 'The model server answers and the configured model is installed. This does not prove that an analysis will succeed.',
  disabled: 'AI analysis is turned off. Findings, steps and evidence work without it.',
  offline: 'Model server offline: the AI service cannot connect to Ollama. Start Ollama and check OLLAMA_URL.',
  model_missing: 'Model missing: Ollama is running, but the configured model is not installed there.',
  request_failed: 'The model server was reached but answered with an error.',
  unreachable: 'The AI service (the "ai" container or pod) could not be reached.',
  unauthorized: "The AI service refused this API's token: give both the same AI_SERVICE_TOKEN.",
  old_service: 'The AI service cannot report the model state yet: deploy the new AI image.',
};
/** -> { state, message, model, ... }. The server address, installed models and technical detail are for administrators only */
async function modelStatus(req, fetcher = fetch) {
  const admin = rec.isAdmin(req); const configured = process.env.OLLAMA_MODEL || '';
  const out = (state, extra = {}) => ({ state, message: MODEL_STATE[state] || MODEL_STATE.request_failed, model: extra.model || configured, digest: extra.digest || '', details: extra.details || {}, ...(admin ? { url: extra.url || '', installed: extra.installed || [], detail: M.clip(extra.detail || '', 300) } : {}) });
  if (!enabled()) return out('disabled');
  let r;
  try { r = await fetcher(GW() + '/v1/model-status', { headers: { 'X-Service-Token': TOKEN() }, signal: AbortSignal.timeout(20000) }); } catch (e) { return out('unreachable', { detail: e.message }); }
  if (r.status === 404) return out('old_service');
  if (r.status === 401) return out('unauthorized');
  const j = await r.json().catch(() => null);
  if (!r.ok || !j || !MODEL_STATE[j.state]) return out('request_failed', { detail: `the AI service answered HTTP ${r.status}` });
  return out(j.state, j);
}

module.exports = { evidenceOf, view, start, job, cancel, peek, modelStatus, MODEL_STATE, MAX_CHARS, plan, jobOf, sanitizeResult, POLICY, stateOfKind, _mem: mem, _inflight: inflight };
