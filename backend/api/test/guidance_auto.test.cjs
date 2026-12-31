'use strict';
// Automatic, persisted, deduplicated AI guidance (src/guidance.js): the job life cycle against a scripted AI gateway and an in-memory history table. No database, no network, no model.
const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const store = require('../src/recommend/store');
const rec = require('../src/routes/recommendations');
const audit = require('../src/audit');
const G = require('../src/guidance');

audit.log = () => {};
const REQ = { user: { name: 'analyst1', role: 'analyst' }, ip: '127.0.0.1', headers: {}, query: {}, body: { auto: true } };
const SUBJ = 'cfgrisk:CRK-' + 'a'.repeat(20);
const facts = (over = {}) => [{ ref: 'E1', label: 'Host', value: 'web-01' }, { ref: 'E2', label: 'Observed', value: over.observed || 'yes' }, { ref: 'E3', label: 'Last checked', value: over.checked || '2026-11-30T10:00:00Z', volatile: true }];
const ev = (over) => G.evidenceOf('Finding X', facts(over), ['reachability unknown']);
const GOOD = { status: 'ok', result: { explanation: 'SSH allows empty passwords (E2).', steps: [{ text: 'Set PermitEmptyPasswords no (E2).', refs: ['E2'], phase: 'apply' }], uncertainty: 'Unsure about your PAM setup.', missing_context: ['Is root login needed?'] }, dropped: [], model: 'qwen2.5:3b', model_digest: 'abc', duration_ms: 1234, prompt_version: 'guidance/2' };

let table; let calls; let script; let available;
function reset() {
  table = []; calls = []; script = []; available = true;
  for (const k of Object.keys(G._mem)) delete G._mem[k]; G._mem.clear(); G._inflight.clear();
  Object.defineProperty(G.POLICY, 'attemptMs', { value: 400, configurable: true }); Object.defineProperty(G.POLICY, 'ttlMs', { value: 3600000, configurable: true });
  G.POLICY.backoffMs = [5, 5]; G.POLICY.maxAttempts = 3; G.POLICY.timeoutAttempts = 2; G.POLICY.autoRetryMs = 600000; G.POLICY.maxAutoFailures = 3; G.POLICY.heartbeatGraceMs = 100;
  process.env.AI_ENABLED = 'true';
}
store.history = async (id) => { if (!available) { const e = new Error('Code: 60. UNKNOWN_TABLE'); throw e; } return table.filter((r) => r.rec_id === id).map(({ rec_id, ...r }) => r).sort((a, b) => (a.ts < b.ts ? 1 : -1)); };
store.add = async (req, id, action, { data = {} } = {}) => {
  if (!available) { const e = new Error(store.MSG); e.unavailable = true; throw e; }
  table.push({ rec_id: id, event_id: crypto.randomUUID(), ts: new Date().toISOString(), user: req.user.name, role: req.user.role, action, status: '', note: '', data: JSON.parse(JSON.stringify(data)) });
};
rec.postJson = async (url, headers, body, ms, signal) => {
  calls.push({ url, body: JSON.parse(body), ms });
  const next = script.shift() || { reply: GOOD };
  if (next.hang) await new Promise((res, rej) => { if (signal) signal.addEventListener('abort', () => { const e = new Error('aborted'); e.name = 'AbortError'; rej(e); }, { once: true }); });
  if (next.throw) throw next.throw;
  return { status: next.status || 200, json: next.reply };
};
const settle = async () => { for (let i = 0; i < 400 && G._inflight.size; i++) await new Promise((r) => setTimeout(r, 10)); assert.strictEqual(G._inflight.size, 0, 'the job finished'); };
const timeoutErr = () => { const e = new Error('timeout'); e.name = 'TimeoutError'; return e; };
const events = () => table.map((r) => r.action);

test('model ready: the first automatic request starts one job, saves the result, and the page then sees it as completed and fresh', async () => {
  reset(); const e = ev();
  const out = await G.start(REQ, SUBJ, 'configuration', e, ['web-01']);
  assert.strictEqual(out.status, 'running'); assert.strictEqual(out.phase, 'queued');
  await settle();
  assert.deepStrictEqual(events().filter((a) => a !== 'ai_attempt'), ['ai_requested', 'ai_started', 'ai_analysis']);
  const v = await G.view(SUBJ, e, REQ);
  assert.strictEqual(v.ai_state.state, 'completed'); assert.strictEqual(v.ai_state.fresh, true); assert.strictEqual(v.ai_state.auto.eligible, false); assert.strictEqual(v.saveable, true);
  assert.strictEqual(v.ai.result.steps[0].refs[0], 'E2'); assert.strictEqual(v.ai.stale, false); assert.strictEqual(v.ai_job.state, 'done');
  assert.strictEqual(calls.length, 1); assert.deepStrictEqual(calls[0].body.refs, ['E1', 'E2', 'E3']);
});

test('deduplication: a second request while one runs, and a request for a fresh result, never reach the model again', async () => {
  reset(); const e = ev(); script = [{ hang: false, reply: GOOD }];
  const [a, b] = await Promise.all([G.start(REQ, SUBJ, 'configuration', e, []), G.start(REQ, SUBJ, 'configuration', e, [])]);
  assert.deepStrictEqual([a.status, b.status].sort(), ['running', 'running']); assert.ok(a.already || b.already, 'the second one is told it is already running');
  await settle(); assert.strictEqual(calls.length, 1);
  const again = await G.start(REQ, SUBJ, 'configuration', e, []);
  assert.strictEqual(again.status, 'ok'); assert.strictEqual(again.reused, true); assert.strictEqual(calls.length, 1, 'a recent valid result is reused');
  const forced = await G.start({ ...REQ, body: { force: true } }, SUBJ, 'configuration', e, []); assert.strictEqual(forced.status, 'running'); await settle(); assert.strictEqual(calls.length, 2, 'a person can force a new one');
});

test('persisted: leaving and returning shows progress, then the finished result, from the history alone (nothing held by the browser)', async () => {
  reset(); const e = ev(); script = [{ hang: true }];
  await G.start(REQ, SUBJ, 'configuration', e, []); await new Promise((r) => setTimeout(r, 30));
  let v = await G.view(SUBJ, e, REQ);                       // "page refresh" while generating
  assert.strictEqual(v.ai_job.state, 'running'); assert.strictEqual(v.ai_job.phase, 'generating'); assert.strictEqual(v.ai_state.state, 'generating'); assert.strictEqual(v.ai_state.auto.eligible, false, 'the page may not start a second one');
  assert.strictEqual((await G.job(SUBJ, REQ)).state, 'generating');
  await G.cancel(REQ, SUBJ); await settle();
  script = [{ reply: GOOD }]; await G.start({ ...REQ, body: { force: true } }, SUBJ, 'configuration', e, []); await settle();
  v = await G.view(SUBJ, e, REQ); assert.strictEqual(v.ai_state.state, 'completed'); assert.ok(v.ai.result.explanation);
});

test('no history table (migration 024 missing): the same states work from memory, and the page says results are not stored', async () => {
  reset(); available = false; const e = ev();
  const out = await G.start(REQ, SUBJ, 'configuration', e, []); assert.strictEqual(out.status, 'running'); assert.match(out.save_note, /memory only/);
  await settle();
  const v = await G.view(SUBJ, e, REQ);
  assert.strictEqual(v.saveable, false); assert.match(v.save_note, /memory only/); assert.strictEqual(v.ai_state.state, 'completed'); assert.ok(v.ai.result.steps.length);
  assert.strictEqual((await G.start(REQ, SUBJ, 'configuration', e, [])).reused, true);
});

test('a job whose process died is recognised as lost after one attempt of silence, never "running" forever, and can be retried', async () => {
  reset(); const e = ev(); const t = Date.now();
  table.push({ rec_id: SUBJ, event_id: 'r', ts: new Date(t - 100).toISOString(), user: 'u', role: 'analyst', action: 'ai_requested', data: { job_id: 'J', evidence_hash: e.hash } });
  table.push({ rec_id: SUBJ, event_id: 's', ts: new Date(t - 50).toISOString(), user: 'u', role: 'analyst', action: 'ai_started', data: { job_id: 'J' } });
  const hist = await store.history(SUBJ);
  assert.strictEqual(G.jobOf(hist, t).state, 'running'); assert.strictEqual(G.jobOf(hist, t + 100000).state, 'failed'); assert.strictEqual(G.jobOf(hist, t + 100000).kind, 'lost');
  const out = await G.start(REQ, SUBJ, 'configuration', e, []);     // the dead request does not block a new one (past the heartbeat limit it is not "alive")
  assert.ok(['running', 'ok'].includes(out.status));
});

test('model unavailable: one attempt, a clear state, and the page stops asking on its own (a person can still retry)', async () => {
  reset(); const e = ev(); script = [{ status: 503, reply: { status: 'error', kind: 'offline', error: 'cannot connect' } }];
  await G.start(REQ, SUBJ, 'configuration', e, []); await settle();
  assert.strictEqual(calls.length, 1, 'a permanent error is not retried');
  const v = await G.view(SUBJ, e, REQ); assert.strictEqual(v.ai_job.state, 'failed'); assert.strictEqual(v.ai_job.ai_state, 'unavailable'); assert.match(v.ai_job.error, /Model server offline/);
  assert.strictEqual(v.ai_state.action, 'blocked'); assert.strictEqual(v.ai_state.auto.eligible, false);
  const auto = await G.start(REQ, SUBJ, 'configuration', e, []); assert.strictEqual(auto.status, 'blocked'); assert.strictEqual(calls.length, 1);
  script = [{ reply: GOOD }]; const manual = await G.start({ ...REQ, body: {} }, SUBJ, 'configuration', e, []); assert.strictEqual(manual.status, 'running'); await settle(); assert.strictEqual((await G.view(SUBJ, e, REQ)).ai_state.state, 'completed');
});

test('timeout: retried once, then a clear "timeout" state with a delay before the page tries again', async () => {
  reset(); const e = ev(); script = [{ throw: timeoutErr() }, { throw: timeoutErr() }];
  await G.start(REQ, SUBJ, 'configuration', e, []); await settle();
  assert.strictEqual(calls.length, 2); assert.strictEqual(calls[0].ms, 400, 'each attempt has a hard limit');
  const v = await G.view(SUBJ, e, REQ); assert.strictEqual(v.ai_job.ai_state, 'timeout'); assert.match(v.ai_job.error, /did not answer in time/);
  assert.strictEqual(v.ai_state.action, 'backoff'); assert.ok(v.ai_state.auto.retry_at); assert.strictEqual((await G.start(REQ, SUBJ, 'configuration', e, [])).status, 'backoff');
});

test('transient errors are retried with backoff and succeed; rate limiting waits for Retry-After and is bounded', async () => {
  reset(); const e = ev(); const refused = () => Object.assign(new Error('connect ECONNREFUSED'), { code: 'ECONNREFUSED' });
  script = [{ throw: refused() }, { status: 429, reply: { status: 'error', error: 'busy', retry_after: 0 } }, { reply: GOOD }];
  await G.start(REQ, SUBJ, 'configuration', e, []); await settle();
  assert.strictEqual(calls.length, 3); const v = await G.view(SUBJ, e, REQ); assert.strictEqual(v.ai.attempts, 3); assert.strictEqual(v.ai_state.state, 'completed');
  assert.strictEqual(events().filter((a) => a === 'ai_attempt').length, 3, 'every attempt is a heartbeat');
  reset(); script = [{ status: 429, reply: { status: 'error' } }, { status: 429, reply: { status: 'error' } }, { status: 429, reply: { status: 'error' } }, { reply: GOOD }];
  await G.start(REQ, SUBJ, 'configuration', e, []); await settle(); assert.strictEqual(calls.length, 3, 'never more than maxAttempts');
  const v2 = await G.view(SUBJ, e, REQ); assert.strictEqual(v2.ai_job.ai_state, 'rate_limited'); assert.match(v2.ai_job.error, /rate limited/);
});

test('malformed or empty model output is an "invalid" state, nothing is shown, no automatic retry loop, and a person can retry safely', async () => {
  reset(); const e = ev();
  for (const bad of [{ status: 'ok', result: { steps: 'not a list' } }, { status: 'ok', result: {} }, { status: 'ok' }, { status: 'ok', result: { explanation: '', steps: [{ text: '   ' }] } }]) {
    reset(); script = [{ reply: bad }]; await G.start(REQ, SUBJ, 'configuration', e, []); await settle();
    const v = await G.view(SUBJ, e, REQ); assert.strictEqual(calls.length, 1); assert.strictEqual(v.ai_job.ai_state, 'invalid'); assert.strictEqual(v.ai, null); assert.match(v.ai_job.error, /malformed|none of it is shown/);
    assert.strictEqual(v.ai_state.action, 'backoff');
  }
  script = [{ reply: GOOD }]; await G.start({ ...REQ, body: { force: true } }, SUBJ, 'configuration', e, []); await settle(); assert.strictEqual((await G.view(SUBJ, e, REQ)).ai_state.state, 'completed');
});

test('output is made safe: control characters removed, only evidence refs kept, sizes bounded, wrong shapes rejected', () => {
  const ok = G.sanitizeResult({ explanation: 'a\u0000b\u0007c', steps: [{ text: 'do it', refs: ['E2', '<script>', 'E999999'], phase: 'apply' }, { text: 5 }, null], uncertainty: 'x'.repeat(5000), missing_context: ['q', 7] });
  assert.strictEqual(ok.explanation, 'a b c'); assert.deepStrictEqual(ok.steps.map((s) => s.refs), [['E2']]); assert.strictEqual(ok.uncertainty.length, 1500); assert.deepStrictEqual(ok.missing_context, ['q']);
  assert.strictEqual(G.sanitizeResult(null), null); assert.strictEqual(G.sanitizeResult({ steps: {} }), null); assert.strictEqual(G.sanitizeResult({ explanation: 5, steps: [] }), null);
  assert.strictEqual(G.sanitizeResult({ explanation: 'x', steps: Array.from({ length: 50 }, () => ({ text: 'a' })) }).steps.length, 20);
});

test('evidence version: a changed fact regenerates, a routine re-scan time does not, and an expired result is regenerated', async () => {
  reset(); const a = ev(); await G.start(REQ, SUBJ, 'configuration', a, []); await settle();
  assert.strictEqual(ev({ checked: '2026-12-01T00:00:00Z' }).hash, a.hash, 'volatile facts are not part of the version'); assert.notStrictEqual(ev({ observed: 'no' }).hash, a.hash);
  assert.strictEqual((await G.start(REQ, SUBJ, 'configuration', ev({ checked: '2026-12-01T00:00:00Z' }), [])).reused, true);
  const b = ev({ observed: 'no' }); const v = await G.view(SUBJ, b, REQ);
  assert.strictEqual(v.ai_state.stale_reason, 'evidence_changed'); assert.strictEqual(v.ai.stale, true); assert.strictEqual(v.ai_state.auto.eligible, true);
  const out = await G.start(REQ, SUBJ, 'configuration', b, []); assert.strictEqual(out.status, 'running'); await settle(); assert.strictEqual(calls.length, 2);
  const hist = await store.history(SUBJ); const p = G.plan(hist, b.hash, Date.now() + 2 * 3600000);
  assert.strictEqual(p.action, 'start'); assert.strictEqual(p.stale_reason, 'expired'); assert.strictEqual(G.plan(hist, b.hash, Date.now()).action, 'reuse');
});

test('cancel stops the request at once and records it; a cancelled job is not retried by the page', async () => {
  reset(); const e = ev(); script = [{ hang: true }];
  await G.start(REQ, SUBJ, 'configuration', e, []); await new Promise((r) => setTimeout(r, 30));
  const t0 = Date.now(); const c = await G.cancel(REQ, SUBJ); await settle();
  assert.strictEqual(c.status, 'cancelled'); assert.ok(Date.now() - t0 < 300); assert.strictEqual(calls.length, 1);
  const v = await G.view(SUBJ, e, REQ); assert.strictEqual(v.ai_job.kind, 'cancelled'); assert.strictEqual(v.ai_job.ai_state, 'cancelled'); assert.strictEqual(table.filter((r) => r.action === 'ai_failed').length, 1);
  assert.strictEqual((await G.cancel(REQ, SUBJ)).status, 'idle');
});

test('disabled AI and missing evidence never reach the model', async () => {
  reset(); process.env.AI_ENABLED = 'false';
  assert.strictEqual((await G.start(REQ, SUBJ, 'configuration', ev(), [])).kind, 'disabled'); process.env.AI_ENABLED = 'true';
  const none = await G.start(REQ, SUBJ, 'configuration', G.evidenceOf('s', [], []), []); assert.strictEqual(none.status, 'blocked'); assert.strictEqual(none.kind, 'no_evidence'); assert.strictEqual(calls.length, 0);
});

test('diagnostics are logged without evidence, prompts, answers or secrets', async () => {
  reset(); const logs = []; const orig = console.log; console.log = (...a) => logs.push(a.join(' '));
  try { script = [{ throw: Object.assign(new Error('connect ECONNREFUSED'), { code: 'ECONNREFUSED' }) }, { reply: GOOD }]; await G.start(REQ, SUBJ, 'configuration', ev({ observed: 'password=hunter2' }), []); await settle(); } finally { console.log = orig; }
  const text = logs.join('\n'); assert.match(text, /"event":"queued"/); assert.match(text, /"event":"attempt"/); assert.match(text, /"event":"done"/);
  assert.ok(!/hunter2|SSH allows|PermitEmptyPasswords|web-01/.test(text), 'no evidence or answer text in the log');
});

test('the AI result never touches findings: saving a result writes only AI history rows', async () => {
  reset(); await G.start(REQ, SUBJ, 'configuration', ev(), []); await settle();
  assert.ok(table.every((r) => r.action.startsWith('ai_') && r.rec_id === SUBJ));
});
