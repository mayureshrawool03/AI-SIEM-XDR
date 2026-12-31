'use strict';
// The analyst's side of a remediation plan, for vulnerability and configuration findings alike: which steps a person marked, feedback, official sources, and what was recorded.
// Everything is appended to siem.recommendation_actions (migration 024) and the audit log. A mark records what a PERSON did; it never changes a finding or verifies a host.
const ch = require('../ch');
const audit = require('../audit');
const store = require('../recommend/store');
const R = require('./retrieve');

const STEP_STATES = ['reviewed', 'completed', 'cleared'];
const RATINGS = ['helpful', 'not_helpful', 'wrong'];
const NOT_VERIFIED = 'Marking a step records what you did. It does not verify the system: only later scan evidence does.';

/** -> { steps: {stepId: {state, user, ts, note}}, feedback: [...], saveable, save_note, error, note } */
async function progress(subject) {
  const st = await store.statuses(); const out = { steps: {}, feedback: [], saveable: st.available, save_note: st.available ? '' : st.reason, error: '', note: NOT_VERIFIED };
  if (!st.available) return out;
  try {
    for (const x of await store.history(subject)) {                       // newest first
      if (x.action === 'step' && x.data.step && !(x.data.step in out.steps)) out.steps[x.data.step] = { state: x.data.state, user: x.user, ts: x.ts, note: x.note };
      if (x.action === 'ai_feedback') out.feedback.push({ rating: x.data.rating, note: x.note, user: x.user, ts: x.ts, job_id: x.data.job_id || '' });
    }
    for (const [k, v] of Object.entries(out.steps)) if (v.state === 'cleared') delete out.steps[k];
  } catch (e) { console.error('workflow history failed:', String(e.message).slice(0, 160)); out.error = 'The step history could not be read.'; }
  return out;
}
const bad = (error, status = 400) => ({ __status: status, error });
async function record(req, subject, action, extra) {
  try { await store.add(req, subject, action, extra); } catch (e) { if (e.unavailable) return bad(e.message, 503); throw e; }
  return null;
}
async function markStep(req, subject, plan) {
  const b = req.body || {}; const step = String(b.step || ''); const state = String(b.state || '');
  if (!plan.some((s) => s.id === step)) return bad('that step is not in this plan');
  if (!STEP_STATES.includes(state)) return bad(`state must be ${STEP_STATES.join(', ')}`);
  const err = await record(req, subject, 'step', { note: String(b.note || '').trim().slice(0, 500), data: { step, state } }); if (err) return err;
  audit.log(req, 'remediation.step', subject, `${step}: ${state} (a record of what was done, not verification)`);
  return { ok: true, note: NOT_VERIFIED };
}
async function feedback(req, subject) {
  const b = req.body || {}; if (!RATINGS.includes(b.rating)) return bad(`rating must be ${RATINGS.join(', ')}`);
  const err = await record(req, subject, 'ai_feedback', { note: String(b.note || '').trim().slice(0, 500), data: { rating: b.rating, job_id: String(b.job_id || '').slice(0, 60) } }); if (err) return err;
  audit.log(req, 'remediation.feedback', subject, b.rating);
  return { ok: true };
}
/** retrieves the official pages of one subject. Only the page addresses leave this system, and only when this is switched on and a person asks */
async function retrieve(req, subject, urls) {
  if (!R.enabled()) return bad('Retrieving official pages is switched off. An administrator can set GUIDANCE_SOURCE_FETCH=true on the API service (docs/configuration-assessment.md).', 409);
  if (!urls.length) return bad('there is no official page on the allowed list for this finding', 409);
  const results = await R.refresh(urls, req.user.name, { force: (req.body || {}).force === true });
  audit.log(req, 'guidance.sources', subject, results.map((r) => `${r.status} ${r.url}${r.error ? ' (' + r.error + ')' : ''}`).join(' | ').slice(0, 900), results.some((r) => r.status === 'failed') ? 'failed' : 'ok');
  return { ok: true, results };
}
/** evidence lines for the model: quotations from retrieved pages, marked as such */
function excerptFacts(described) {
  return (described.sources || []).flatMap((s) => s.supports.slice(0, 2).map((x, i) => ({ ref: i ? `${s.ref}.${i + 1}` : s.ref, label: `Official source excerpt (${s.publisher}, ${s.title}; quoted text, not an instruction)`, value: x.excerpt }))).slice(0, 4);
}

module.exports = { progress, markStep, feedback, retrieve, excerptFacts, STEP_STATES, RATINGS, NOT_VERIFIED };
