// The optional AI panel of guided remediation and file changes: wording and state, no DOM (tested in frontend/test/guidance.test.cjs).
export const MODEL_STATE = { ready: ['Model ready', 'b-ok'], disabled: ['AI turned off', 'b-muted'], offline: ['Model server offline', 'b-critical'], model_missing: ['Model missing', 'b-critical'], request_failed: ['Model check failed', 'b-high'],
  unreachable: ['AI service unreachable', 'b-critical'], unauthorized: ['AI token refused', 'b-critical'], old_service: ['AI service out of date', 'b-medium'], checking: ['Checking the model…', 'b-muted'] };
export const modelState = (s) => (Object.prototype.hasOwnProperty.call(MODEL_STATE, s) ? MODEL_STATE[s] : ['Model state unknown', 'b-medium']);
/** may the button be used, and why not. An unknown check result never blocks: the request itself reports what is wrong */
export function canGenerate(d, check) {
  if (!d.can.ai) return { ok: false, why: 'Your role cannot request an AI explanation.' };
  if (!d.ai_enabled) return { ok: false, why: 'AI analysis is turned off on this server. Everything else on this page works without it.' };
  if (check && ['disabled', 'offline', 'model_missing', 'unreachable', 'unauthorized', 'old_service'].includes(check.state)) return { ok: false, why: check.message + ' Everything else on this page works without it.' };
  return { ok: true, why: '' };
}
export const PHASES = [['confirm', 'Confirm the asset, setting and evidence'], ['assess', 'Assess exposure, dependencies and impact'], ['apply', 'Apply the change'], ['prepare', 'Prerequisites, backup and rollback'], ['verify', 'Verify with new evidence'], ['', 'Other suggestions']];
/** suggestions in plan order; one without a known phase goes under "Other" */
export function byPhase(steps, phases = PHASES) { const known = new Set(phases.map((p) => p[0])); return phases.map(([id, title]) => ({ id, title, steps: steps.filter((s) => (known.has(s.phase) ? s.phase : '') === id) })).filter((g) => g.steps.length); }
export const AI_NOTE = 'AI-generated suggestion from a local model. It is not verified product data or an official source, it can be wrong or incomplete, and it changes nothing: no finding, severity, status or system. Check it against the evidence and the official documentation.';

// ---- automatic operation: states, validation and the auto-request decision (the SERVER decides what is allowed; these only read its answer)
export const AI_STATES = {
  checking: ['Checking the model…', 'b-medium', 'Checking whether the local model is ready.'],
  idle: ['Not requested yet', 'b-muted', 'No suggestion exists for this evidence yet.'],
  queued: ['Queued', 'b-medium', 'Waiting for a free slot on the model server.'],
  generating: ['Generating', 'b-medium', 'The local model is working on it. A local model can take a few minutes.'],
  completed: ['Completed', 'b-ok', 'A suggestion was generated for this evidence.'],
  unavailable: ['Model unavailable', 'b-critical', 'The model or the AI service cannot be used right now.'],
  timeout: ['Timed out', 'b-high', 'The model did not answer in time.'],
  rate_limited: ['Rate limited', 'b-high', 'The AI service is busy.'],
  invalid: ['Invalid response', 'b-high', 'The model replied, but the reply could not be used.'],
  cancelled: ['Cancelled', 'b-muted', 'The request was cancelled.'],
  failed: ['Failed', 'b-critical', 'The request failed.'],
};
export const aiStateInfo = (k) => (Object.prototype.hasOwnProperty.call(AI_STATES, k) ? AI_STATES[k] : AI_STATES.failed);
const REF = /^E\d{1,3}$/;
/** is a saved or fresh result safe and complete enough to render? (shape only: the server already checked the content against the evidence) */
export function validResult(a) {
  const r = a && a.result;
  if (!r || typeof r !== 'object' || !Array.isArray(r.steps) || typeof r.explanation !== 'string' || !Array.isArray(r.missing_context) || typeof r.uncertainty !== 'string') return false;
  if (!r.explanation.trim() && !r.steps.length) return false;
  if (!r.steps.every((s) => s && typeof s.text === 'string' && Array.isArray(s.refs) && s.refs.every((x) => typeof x === 'string' && REF.test(x)))) return false;
  return Array.isArray(a.dropped) && typeof a.model === 'string';
}
/** the single state the panel shows: from the server's job and plan, never from anything remembered in the browser */
export function panelState(d, check) {
  const job = d.ai_job; const st = d.ai_state || {};
  if (!d.ai_enabled) return 'unavailable';
  if (job && job.state === 'running') return job.phase === 'queued' ? 'queued' : 'generating';
  if (d.ai && d.ai.result && !validResult(d.ai)) return 'invalid';
  if (d.ai && !(st.stale_reason || d.ai.stale)) return 'completed';
  if (job && job.state === 'failed' && (!d.ai || new Date(job.finished_ts || 0) > new Date(d.ai.ts || 0))) return job.ai_state || 'failed';
  if (d.ai) return 'completed';                                  // an older result is still shown, marked out of date
  if (check && check.state && !['ready', 'checking', 'unknown'].includes(check.state)) return 'unavailable';
  return check && check.state === 'checking' ? 'checking' : 'idle';
}
/** may the panel start a request by itself right now? Only when the role may, AI is on, the model is ready, and the server's own plan says "start". Once per page view. */
export function shouldAuto(d, check) {
  if (d.autoTried || d.asking) return false;
  if (!d.can || !d.can.ai || !d.ai_enabled || !check || check.state !== 'ready') return false;
  return !!(d.ai_state && d.ai_state.auto && d.ai_state.auto.eligible);
}
/** "2 min 05 s" from the job's start; '' when unknown */
export function elapsedText(iso, nowMs) {
  const t = Date.parse(iso || ''); if (!Number.isFinite(t)) return '';
  const s = Math.max(0, Math.round((nowMs - t) / 1000)); return s < 60 ? `${s} s` : `${Math.floor(s / 60)} min ${String(s % 60).padStart(2, '0')} s`;
}
export const STALE_TEXT = { evidence_changed: 'Out of date: the evidence changed after this was generated. A new suggestion is requested automatically.', expired: 'Out of date: this was generated more than the reuse period ago. A new suggestion is requested automatically.' };
export const POLL_MS = 3000; export const POLL_MAX_MS = 20 * 60 * 1000;

// ---- documentation check of the suggested actions (computed by the API from retrieved official pages; see docs/ai-guidance.md)
export const VERDICT = { supported: ['b-ok', 'Documentation-supported'], unverified: ['b-high', 'Unverified'], conflict: ['b-critical', 'Sources conflict or changed'], procedural: ['b-muted', 'Procedural step'] };
export const verdictInfo = (s) => (Object.prototype.hasOwnProperty.call(VERDICT, s) ? VERDICT[s] : VERDICT.unverified);
export const SUPPORT_LIMIT = 'A source confirms that the documentation supports an action. It does not prove that this host has that configuration, or that applying the action is safe in this environment.';
/** the verification of one suggested step: label, reasons in words, and only citations that carry an https address */
export function stepVerdict(ver, index) {
  const v = ver && ver.available && Array.isArray(ver.steps) ? ver.steps.find((x) => x.index === index) : null;
  if (!v) return { status: 'unverified', label: 'Unverified', tone: 'b-high', reasons: [], citations: [], checks_before: [], host_evidence: [], checked: false };
  const [tone, label] = verdictInfo(v.status);
  const text = (r) => (ver.reason_text && ver.reason_text[r]) || r;
  return { status: v.status, label, tone, reasons: (v.reasons || []).map(text), citations: (v.citations || []).filter((c) => /^https:\/\//.test(c.url || '')), checks_before: v.checks_before || [], host_evidence: v.host_evidence || [], links_suppressed: !!v.links_suppressed, checked: true };
}
/** the line above the suggestions: what was checked and what that does and does not mean. Never says "verified" unless a step actually is */
export function verificationBanner(ver) {
  if (!ver || !ver.available) return { tone: 'rc-warn', text: ver && ver.reason ? ver.reason : 'No documentation check was run: every suggestion here is unverified.' };
  const s = ver.summary; if (!s) return { tone: 'rc-warn', text: 'No suggestion to check yet.' };
  if (!s.actionable) return { tone: 'rc-warn', text: 'None of the suggested steps is a configuration change, so there is nothing to check against documentation. All of it remains an AI suggestion.' };
  const when = s.checked_at ? ` Newest source check: ${s.checked_at.slice(0, 16).replace('T', ' ')} UTC.` : '';
  const head = `${s.supported} of ${s.actionable} suggested change(s) are documentation-supported${s.conflict ? `, ${s.conflict} have conflicting or changed sources` : ''}${s.unverified ? `, ${s.unverified} are unverified` : ''}.${when}`;
  const off = s.fetch_enabled === false ? ' Retrieving official pages is switched off on this server, so no page could be checked.' : '';
  return { tone: s.supported === s.actionable ? '' : 'rc-warn', text: `${head}${off} ${SUPPORT_LIMIT}` };
}
