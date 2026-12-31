// The AI panel shown under verified data. It never mixes with it: its own dashed card, a standing warning, the evidence lines it was given, and what was removed from its reply.
// Automatic: when the model is ready and the server's plan says a request is needed, the panel asks by itself. All state comes from the server (queued / generating / completed / failed),
// so leaving the page, refreshing it or opening it elsewhere shows the same thing. The browser keeps no flag that could outlive the job.
import { h, api, loading } from './lib.js';
import * as G from './guidance.js';
import { badge, card, muted, listOf, when } from './labels.js';

const polls = new Map();        // base -> { stop, tick, reload }: one poller per subject; it ends by itself and never outlives the panel on screen
let visibilityHooked = false;
const hookVisibility = () => { if (visibilityHooked) return; visibilityHooked = true; document.addEventListener('visibilitychange', () => { if (!document.hidden) for (const p of polls.values()) p.tick(); }); };

const outside = (url, text) => (/^https:\/\//.test(url || '') ? h('a', { href: url, target: '_blank', rel: 'noopener noreferrer' }, text) : h('span', {}, text));
/** the standing line above the suggestions: what was checked against official documentation, and what that does not prove */
function verificationBox(ver) {
  const b = G.verificationBanner(ver);
  return h('div', { class: 'notice ' + b.tone, role: 'note', 'data-verification': ver && ver.summary ? ver.summary.state : 'none' }, b.text,
    ver && ver.summary && ver.summary.conflicts && ver.summary.conflicts.length ? h('ul', { class: 'rc-list' }, ver.summary.conflicts.map((c) => h('li', {}, c))) : null);
}
/** one suggested step: its text, its verdict, host evidence it cites, the documentation passages behind it, and what to check before acting. Host data and documentation are kept apart. */
function stepView(step, v, line) {
  const cites = v.citations.map((c) => h('div', { class: 'rm-item' }, h('div', {}, outside(c.url, `${c.publisher}: ${c.title}`)),
    muted(`Applies to: ${c.applies}`), muted(`Applicability to this host: ${c.applicability.state === 'confirmed' ? 'confirmed' : 'NOT confirmed'}. ${c.applicability.text}`),
    muted(`Source checked: ${c.retrieved_ts ? when(c.retrieved_ts) : 'not recorded'}${c.page_updated ? ` · page updated ${c.page_updated}${c.page_updated_basis === 'http_header' ? ' (server header)' : ''}` : ''}${c.stale ? ' · older than 30 days' : ''}${c.changed ? ' · page changed since an earlier retrieval' : ''}`),
    h('blockquote', { class: 'muted small' }, 'Passage (quoted from the official page, untrusted text): ', c.excerpt || c.anchor)));
  return h('div', {}, h('div', {}, step.text, ' ', h('span', { class: 'rc-refs' }, step.refs.map((x) => h('span', { class: 'tag', title: (line(x) || {}).text || 'This reference is not in the evidence given to the model' }, x)))),
    v.checked ? h('div', { class: 'row' }, badge(v.tone, v.label)) : null,
    v.reasons.length && v.status !== 'supported' ? listOf(v.reasons, '') : null,
    v.links_suppressed ? muted('A web address in this suggestion is not one of the registered official sources, so it is not shown as a link.') : null,
    v.host_evidence.length ? muted('Host data this step relies on: ' + v.host_evidence.map((x) => `${x.ref} (${x.text})`).join('; ')) : null,
    cites.length ? h('details', { open: v.status === 'supported' ? 'open' : null }, h('summary', {}, `Documentation evidence (${cites.length})`), cites, muted(G.SUPPORT_LIMIT)) : null,
    v.checks_before.length ? h('details', {}, h('summary', {}, 'Check before acting on this'), listOf(v.checks_before, '')) : null);
}

/** base: the API path of the subject, e.g. /remediation/<id>; d: what the API returned for it; reload: read the page again.
 *  io (optional) says how a page's own endpoints are called: ask(body), job(), cancel(), feedback(body) */
export function guidancePanel(base, d, reload, io = null) {
  const calls = io || {};
  const ask = (body) => (calls.ask ? calls.ask(body) : api(base + '/ai', { method: 'POST', body }));
  const jobOf = () => (calls.job ? calls.job() : api(base + '/ai-job'));
  const cancelJob = () => (calls.cancel ? calls.cancel() : api(base + '/ai-cancel', { method: 'POST', body: {} }));
  const sendFeedback = (body) => (calls.feedback ? calls.feedback(body) : api(base + '/feedback', { method: 'POST', body }));
  const manual = calls.manual || null;      // { title, note, heading, idle, ask, stale, phases }: the model is asked only when a person asks, and there is no documentation check
  const box = card(manual ? manual.title : 'AI-generated suggestions (optional)'); box.classList.add('rc-ai'); box.dataset.subject = base;
  const live = () => document.querySelector(`.rc-ai[data-subject="${CSS.escape(base)}"]`);
  const redraw = () => { const el = live(); if (el) el.replaceWith(guidancePanel(base, d, reload, io)); };

  // ---- the model check (is the local model reachable and installed?)
  const check = d.modelCheck || { state: 'checking' };
  if (!d.modelCheck && !d.checking) { d.checking = true; api('/ai/model-check').then((c) => { d.modelCheck = c; redraw(); }).catch(() => { d.modelCheck = { state: 'unknown', message: 'The model state could not be checked.' }; redraw(); }); }
  const [mlabel, mtone] = G.modelState(check.state); const gate = G.canGenerate(d, check);
  const state = G.panelState(d, check); const [slabel, stone, stext] = G.aiStateInfo(state);
  const job = d.ai_job; const running = state === 'queued' || state === 'generating';
  const body = box.lastChild; const add = (...nodes) => body.append(...nodes.filter(Boolean));       // append() writes a null as the word "null"

  // ---- automatic request: once per page view, only when the server's plan allows it
  if (!manual && G.shouldAuto(d, check)) {
    d.autoTried = true;
    setTimeout(async () => {
      d.asking = true; redraw();
      try { const out = await ask({ auto: true }); d.asking = false; if (out.status === 'error') d.localError = out.error; reload(); }
      catch (e) { d.asking = false; d.localError = 'The request could not be sent: ' + e.message; redraw(); }
    }, 0);
  }
  const userAsk = (force) => async () => {
    d.asking = true; d.localError = ''; redraw();
    try { const out = await ask(force ? { force: true } : {}); d.asking = false; if (out.status === 'error' || out.status === 'blocked') d.localError = out.error || ''; reload(); }
    catch (e) { d.asking = false; d.localError = 'The request could not be sent: ' + e.message; redraw(); }
  };
  const cancel = async () => { try { await cancelJob(); } catch (e) { d.localError = 'Could not cancel: ' + e.message; } reload(); };

  // ---- poll while the server says it is running; stops by itself when it finishes, when the panel leaves the page, or after POLL_MAX_MS
  if (running || d.asking) {
    hookVisibility();
    const cur = polls.get(base);
    if (cur) cur.reload = reload;
    else {
      const t0 = Date.now(); let misses = 0; let timer = null;
      const entry = { reload, tick: () => { clearTimeout(timer); loop(); }, stop: () => { clearTimeout(timer); polls.delete(base); } };
      const loop = async () => {
        if (!live()) return entry.stop();
        if (Date.now() - t0 > G.POLL_MAX_MS) { d.localError = 'Still not finished after 20 minutes. It may have stalled: refresh the page to see its state, or try again.'; entry.stop(); return redraw(); }
        let out = null;
        try { out = await jobOf(); misses = 0; } catch (e) { if (e.status === 401) return entry.stop(); if (++misses >= 5) { d.localError = 'Could not check on the request: ' + e.message; entry.stop(); return redraw(); } }
        if (out && (out.state === 'queued' || out.state === 'generating')) { const el = live(); const t = el && el.querySelector('[data-ai-elapsed]'); if (t) t.textContent = G.elapsedText(out.job && out.job.requested_ts, Date.now()); timer = setTimeout(loop, G.POLL_MS); return; }
        if (out) { entry.stop(); return entry.reload(); }          // finished (completed or failed): read the page again so everything is consistent
        timer = setTimeout(loop, G.POLL_MS);
      };
      polls.set(base, entry); timer = setTimeout(loop, 1500);
    }
  }

  add(h('div', { class: 'notice rc-ai-note' }, manual ? manual.note : G.AI_NOTE),
    h('div', { class: 'row' }, badge(mtone, mlabel, check.message), h('span', { class: 'muted small' }, check.model ? `Configured model: ${check.model}${check.digest ? ' (' + check.digest.slice(0, 12) + ')' : ''}` : ''),
      check.state !== 'checking' ? h('button', { type: 'button', class: 'lnk', onclick: () => { d.modelCheck = null; d.checking = false; redraw(); } }, 'Check again') : null),
    check.state !== 'ready' && check.state !== 'checking' ? muted((check.message || '') + (check.detail ? ' Technical detail: ' + check.detail : '') + (check.installed && check.state === 'model_missing' ? ' Installed: ' + (check.installed.join(', ') || 'none') : '')) : null);

  // ---- the state, always visible, never an endless spinner: every state names what happens next
  const next = d.ai_state && d.ai_state.auto && d.ai_state.auto.retry_at ? ` A new automatic attempt is allowed after ${when(d.ai_state.auto.retry_at)}.` : '';
  const live2 = h('div', { class: 'row', 'aria-live': 'polite' }, badge(stone, slabel, stext), running ? h('span', { class: 'muted small' }, 'Started ', h('span', { 'data-ai-elapsed': '' }, G.elapsedText(job && job.requested_ts, Date.now())), ' ago', job && job.attempt > 1 ? ` · attempt ${job.attempt} of ${(d.ai_state && d.ai_state.policy && d.ai_state.policy.max_attempts) || 3}` : '') : null);
  add(live2);
  if (running) add(loading(state === 'queued' ? 'Queued: waiting for a free slot on the model server. You can leave this page; the result is shown here when you come back.' : 'Generating with the local model. This can take a few minutes. You can leave this page; the result is saved and shown here when you come back.'));
  if (d.asking && !running) add(loading('Sending the request…'));
  if (d.localError) add(h('div', { class: 'notice rc-bad-note', role: 'alert' }, d.localError));
  if (!running && !d.asking && job && job.state === 'failed' && ['unavailable', 'timeout', 'rate_limited', 'invalid', 'cancelled', 'failed'].includes(state)) add(h('div', { class: 'notice rc-bad-note', role: 'alert' }, job.error + next));
  if (state === 'invalid' && d.ai && !G.validResult(d.ai)) add(h('div', { class: 'notice rc-bad-note', role: 'alert' }, 'The saved suggestion is malformed and is not shown. Try again to generate a new one.'));
  if (d.save_note) add(muted(d.save_note));
  if (!gate.ok && gate.why && !running) add(muted(gate.why));

  // ---- the result (validated before it is drawn; every value is text)
  const feedbackRow = () => {
    if (!d.can.triage || !d.progress || !d.progress.saveable) return null;
    const note = h('input', { type: 'text', maxlength: 500, 'aria-label': 'Feedback note', placeholder: 'What was useful or wrong (optional)' }); const out = h('span', { class: 'muted small', 'aria-live': 'polite' });
    const send = (rating) => async () => { try { await sendFeedback({ rating, note: note.value.trim(), job_id: (d.ai || {}).job_id || '' }); out.textContent = 'Feedback recorded. It changes nothing automatically.'; } catch (x) { out.textContent = x.message; } };
    const last = (d.progress.feedback || [])[0];
    return h('div', {}, h('div', { class: 'row' }, h('span', { class: 'muted small' }, 'Feedback:'), note, [['helpful', 'Helpful'], ['not_helpful', 'Not helpful'], ['wrong', 'Wrong']].map(([v, l]) => h('button', { type: 'button', class: 'mini-btn', onclick: send(v) }, l)), out), last ? muted(`Last feedback: ${String(last.rating).replace(/_/g, ' ')}`) : null);
  };
  const a = d.ai;
  if (a && G.validResult(a)) {
    const r = a.result; const line = (ref) => (a.evidence_lines || []).find((x) => x.ref === ref);
    if (running) add(muted('The previous result is shown below until the new one is ready.'));
    add(...[(d.ai_state && d.ai_state.stale_reason) ? h('div', { class: 'notice rc-warn' }, manual ? manual.stale : G.STALE_TEXT[d.ai_state.stale_reason] || 'Out of date.') : null,
      muted(`Model ${a.model} · ${when(a.ts)} · requested by ${a.user}${a.attempts > 1 ? ` · ${a.attempts} attempts` : ''}`),
      r.explanation ? h('div', {}, h('h4', {}, 'Explanation ', badge('rc-hypo', 'AI suggestion')), h('p', {}, r.explanation)) : null,
      h('h4', {}, manual ? manual.heading : 'Suggestions, by plan step ', badge('rc-hypo', 'AI-generated suggestion')), manual ? null : verificationBox(d.ai_verification),
      r.steps.length ? h('div', {}, G.byPhase(r.steps, manual ? manual.phases : G.PHASES).map((g) => h('div', {}, h('h5', {}, g.title), h('ul', { class: 'rc-list' }, g.steps.map((s) => h('li', {}, stepView(s, G.stepVerdict(d.ai_verification, r.steps.indexOf(s)), line))))))) : muted('The model gave no steps.'),
      r.missing_context.length ? h('div', {}, h('h4', {}, 'Missing context, according to the model'), listOf(r.missing_context, '')) : null,
      h('h4', {}, 'Uncertainty'), h('p', {}, r.uncertainty || 'The model gave no statement (or it was removed). Treat everything above as uncertain.'),
      feedbackRow(),
      h('details', {}, h('summary', {}, manual ? 'What the model was given (the numbered evidence lines)' : 'Host data and quoted passages the model was given (the numbered evidence lines)'), h('ol', { class: 'rc-lines' }, (a.evidence_lines || []).map((l) => h('li', {}, h('b', {}, l.ref + ' '), l.text)))),
      (a.dropped || []).length ? h('details', {}, h('summary', {}, `${a.dropped.length} statement(s) removed by the checks`), listOf(a.dropped, '')) : null].filter(Boolean));
  } else if (!running && !d.asking && state === 'idle') add(muted(manual ? manual.idle : gate.ok && check.state === 'ready' ? 'A suggestion is requested automatically.' : 'No AI suggestion yet. It is optional.'));

  // ---- controls: cancel while running; try again after a failure; regenerate when a result exists. The automatic request needs none of them.
  add(h('div', { class: 'row' },
    running ? h('button', { type: 'button', class: 'mini-btn', onclick: cancel }, 'Cancel') : null,
    !running && !d.asking && (state === 'completed' || a) ? h('button', { type: 'button', class: 'mini-btn', disabled: !gate.ok, onclick: userAsk(true) }, 'Generate again') : null,
    !running && !d.asking && !a && ['unavailable', 'timeout', 'rate_limited', 'invalid', 'cancelled', 'failed', 'idle'].includes(state) ? h('button', { type: 'button', class: 'mini-btn', disabled: !gate.ok, onclick: userAsk(true) }, state === 'idle' ? (manual ? manual.ask : 'Generate now') : 'Try again') : null,
    !running && !d.asking && a && state !== 'completed' ? h('button', { type: 'button', class: 'mini-btn', disabled: !gate.ok, onclick: userAsk(true) }, 'Try again') : null));
  return box;
}
