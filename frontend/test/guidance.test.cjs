'use strict';
// MITRE, remediation, integrity and AI-panel logic of the console (public/attack.js, remediation.js, integrity.js, guidance.js)
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const load = (f) => import('../public/' + f);
const pub = (f) => fs.readFileSync(path.join(__dirname, '..', 'public', f), 'utf8');

test('the AI button: unavailable model states block with a reason; the page itself never depends on them', async () => {
  const G = await load('guidance.js'); const d = { can: { ai: true }, ai_enabled: true };
  for (const state of ['offline', 'model_missing', 'unreachable', 'unauthorized', 'old_service', 'disabled']) { const r = G.canGenerate(d, { state, message: 'because.' }); assert.strictEqual(r.ok, false, state); assert.match(r.why, /Everything else on this page works/); }
  assert.strictEqual(G.canGenerate(d, { state: 'ready' }).ok, true); assert.strictEqual(G.canGenerate(d, { state: 'unknown' }).ok, true);
  assert.strictEqual(G.canGenerate({ can: { ai: false }, ai_enabled: true }, { state: 'ready' }).ok, false);
  assert.strictEqual(G.modelState('model_missing')[0], 'Model missing'); assert.strictEqual(G.modelState('??')[0], 'Model state unknown'); assert.match(G.AI_NOTE, /not verified product data/);
});

test('status changes and reviews need a note where it matters, and a confirmation', async () => {
  const R = await load('remediation.js'); const I = await load('integrity.js');
  assert.ok(R.statusProblem('accepted_risk', '', true, 'open')); assert.ok(R.statusProblem('resolved', 'x', true, 'open')); assert.ok(R.statusProblem('in_progress', '', false, 'open')); assert.ok(R.statusProblem('open', '', true, 'open'));
  assert.strictEqual(R.statusProblem('in_progress', '', true, 'open'), '');
  assert.ok(I.reviewProblem('approved', '', true)); assert.ok(I.reviewProblem('unexplained', 'checked tickets', false)); assert.strictEqual(I.reviewProblem('unknown', '', true), '');
});

test('integrity: hosts needing attention come first and nothing is called intact', async () => {
  const I = await load('integrity.js');
  const hosts = [{ state: 'reporting', hostname: 'a' }, { state: 'agent_offline', hostname: 'b' }, { state: 'incomplete', hostname: 'c' }];
  assert.deepStrictEqual(I.sortHosts(hosts).map((h) => h.hostname), ['b', 'c', 'a']);
  assert.match(I.coverageSentence(hosts), /^1 of 3.*2 do not or cannot be confirmed.*not proof of integrity/); assert.match(I.coverageSentence([]), /nothing is being checked/);
  assert.strictEqual(I.reviewInfo('weird')[1], 'not reviewed'); assert.strictEqual(I.baselineInfo('??')[1], 'unknown');
});

test('ATT&CK: sub-techniques sit under their parent, filters work, and missing alerts prove nothing', async () => {
  const K = await load('attack.js');
  const list = [{ id: 'T1059.004', sub: true, parent: 'T1059', tactics: ['Execution'] }, { id: 'T1110', sub: false, tactics: ['Credential Access'] }, { id: 'T1059', sub: false, tactics: ['Execution'] }, { id: 'T1552.007', sub: true, parent: 'T1552', tactics: ['Credential Access'] }];
  assert.deepStrictEqual(K.nest(list).map((t) => t.id), ['T1110', 'T1059', 'T1059.004', 'T1552.007']);
  assert.strictEqual(K.filterTechniques(list, { tactic: 'Execution' }).length, 2); assert.strictEqual(K.tabOf({ tab: 'x' }), 'overview'); assert.strictEqual(K.techniqueId('T1110<script>'), ''); assert.match(K.NOT_PROOF, /does not mean it cannot happen/);
});

test('every import of the new page modules is exported, and the console routes to them', () => {
  for (const page of ['attackpage.js', 'remediationpage.js', 'integritypage.js', 'guidancepanel.js', 'labels.js']) for (const [, names, file] of pub(page).matchAll(/import \{([^}]+)\} from '\.\/([\w.]+)'/g)) for (const n of names.split(',').map((x) => x.trim())) assert.match(pub(file), new RegExp(`export (async )?(function|const|class|let) ${n}\\b`), `${page}: ${n} from ${file}`);
  const app = pub('app.js'); for (const re of [/remediation: \(f\) => remediationPage/, /changePage\(f/, /monitoringPanel\(f/, /attackView\(f/, /go\('remediation', \{ id \}\)/]) assert.match(app, re);
  assert.doesNotMatch(app, /\/status`, \{ method: 'POST', body: \{ status: st\.value/, 'the unconfirmed status change is gone');
});

// ---- automatic operation
const goodResult = () => ({ result: { explanation: 'e', steps: [{ text: 's', refs: ['E1'], phase: 'apply' }], uncertainty: 'u', missing_context: [] }, dropped: [], model: 'm', ts: '2026-11-30T10:00:00Z', user: 'a', evidence_lines: [] });
const baseD = (o = {}) => ({ can: { ai: true, triage: false }, ai_enabled: true, ai: null, ai_job: null, ai_state: { auto: { eligible: true }, stale_reason: '' }, ...o });

test('the panel asks by itself only when the role may, AI is on, the model is ready and the server says a request is needed, and only once per view', async () => {
  const G = await import('../public/guidance.js'); const ready = { state: 'ready' };
  assert.strictEqual(G.shouldAuto(baseD(), ready), true);
  assert.strictEqual(G.shouldAuto(baseD(), { state: 'offline' }), false); assert.strictEqual(G.shouldAuto(baseD(), { state: 'checking' }), false); assert.strictEqual(G.shouldAuto(baseD(), { state: 'unknown' }), false);
  assert.strictEqual(G.shouldAuto(baseD({ can: { ai: false } }), ready), false); assert.strictEqual(G.shouldAuto(baseD({ ai_enabled: false }), ready), false);
  assert.strictEqual(G.shouldAuto(baseD({ ai_state: { auto: { eligible: false } } }), ready), false, 'the server plan decides (fresh result, running job, back-off, permanent failure)');
  assert.strictEqual(G.shouldAuto(baseD({ ai_state: undefined }), ready), false); assert.strictEqual(G.shouldAuto(baseD({ autoTried: true }), ready), false); assert.strictEqual(G.shouldAuto(baseD({ asking: true }), ready), false);
});

test('every state is named from the server\'s answer: queued, generating, completed, unavailable, timeout, rate limited, invalid, cancelled, failed', async () => {
  const G = await import('../public/guidance.js'); const ready = { state: 'ready' };
  const job = (o) => ({ job_id: 'J', state: 'running', phase: 'queued', ...o });
  assert.strictEqual(G.panelState(baseD({ ai_job: job() }), ready), 'queued'); assert.strictEqual(G.panelState(baseD({ ai_job: job({ phase: 'generating' }) }), ready), 'generating');
  assert.strictEqual(G.panelState(baseD({ ai: goodResult() }), ready), 'completed');
  for (const k of ['unavailable', 'timeout', 'rate_limited', 'invalid', 'cancelled', 'failed']) assert.strictEqual(G.panelState(baseD({ ai_job: { state: 'failed', ai_state: k, finished_ts: '2026-11-30T11:00:00Z' } }), ready), k);
  assert.strictEqual(G.panelState(baseD(), { state: 'offline' }), 'unavailable'); assert.strictEqual(G.panelState(baseD({ ai_enabled: false }), ready), 'unavailable');
  assert.strictEqual(G.panelState(baseD(), { state: 'checking' }), 'checking'); assert.strictEqual(G.panelState(baseD(), ready), 'idle');
  assert.strictEqual(G.panelState(baseD({ ai: goodResult(), ai_state: { auto: {}, stale_reason: 'evidence_changed' }, ai_job: { state: 'failed', ai_state: 'timeout', finished_ts: '2026-11-30T11:00:00Z' } }), ready), 'timeout', 'a newer failure of a regeneration is shown, the older result stays visible');
  assert.strictEqual(G.panelState(baseD({ ai: goodResult(), ai_state: { auto: {}, stale_reason: 'expired' } }), ready), 'completed', 'an out-of-date result is still shown, marked as such');
  for (const k of ['checking', 'idle', 'queued', 'generating', 'completed', 'unavailable', 'timeout', 'rate_limited', 'invalid', 'cancelled', 'failed']) assert.ok(G.aiStateInfo(k)[0] && G.aiStateInfo(k)[2], k);
  assert.strictEqual(G.aiStateInfo('weird')[0], 'Failed');
});

test('a malformed saved or returned result is never drawn', async () => {
  const G = await import('../public/guidance.js'); const g = goodResult();
  assert.strictEqual(G.validResult(g), true);
  for (const bad of [null, {}, { result: null }, { ...g, result: { ...g.result, steps: 'x' } }, { ...g, result: { ...g.result, explanation: 5 } }, { ...g, result: { ...g.result, steps: [{ text: 'a', refs: ['<img>'] }] } }, { ...g, result: { explanation: ' ', steps: [], uncertainty: '', missing_context: [] } }, { ...g, dropped: undefined }, { ...g, model: undefined }, { ...g, result: { ...g.result, steps: [null] } }])
    assert.strictEqual(G.validResult(bad), false, JSON.stringify(bad).slice(0, 60));
  assert.strictEqual(G.panelState(baseD({ ai: { ...g, result: { ...g.result, steps: 'x' } } }), { state: 'ready' }), 'invalid');
});

test('elapsed time and the polling bounds are finite; the panel source has no unbounded loop and no browser-side job flag', async () => {
  const G = await import('../public/guidance.js'); const fs = require('fs'); const path = require('path');
  assert.strictEqual(G.elapsedText('2026-11-30T10:00:00Z', Date.parse('2026-11-30T10:00:42Z')), '42 s'); assert.strictEqual(G.elapsedText('2026-11-30T10:00:00Z', Date.parse('2026-11-30T10:02:05Z')), '2 min 05 s'); assert.strictEqual(G.elapsedText('', 1), '');
  assert.ok(G.POLL_MS >= 1000 && G.POLL_MAX_MS <= 30 * 60 * 1000);
  const src = fs.readFileSync(path.join(__dirname, '../public/guidancepanel.js'), 'utf8');
  assert.doesNotMatch(src, /\bbusy\b/, 'no module-level busy flag that can outlive the job'); assert.match(src, /POLL_MAX_MS/); assert.doesNotMatch(src, /innerHTML/);
  assert.match(src, /visibilitychange/, 'returning to the tab refreshes a running job');
});

// ---- documentation check of suggested actions
const verOf = (steps, summary) => ({ available: true, steps, summary: summary || null, reason_text: { not_retrieved: 'The official page has not been retrieved yet.', version_unclear: 'The documentation cannot be tied to this host\'s version.' } });
const cite = (o = {}) => ({ url: 'https://learn.microsoft.com/x', publisher: 'Microsoft Learn', title: 'T', applies: 'Windows', retrieved_ts: '2026-11-30T10:00:00Z', applicability: { state: 'confirmed', text: 'names it' }, excerpt: 'quote', ...o });

test('a step with no verification is Unverified, never silently verified; reasons are shown in words; only https citations are kept', async () => {
  const G = await import('../public/guidance.js');
  for (const ver of [null, undefined, { available: false }, verOf([])]) { const v = G.stepVerdict(ver, 0); assert.deepStrictEqual([v.status, v.label, v.checked], ['unverified', 'Unverified', false]); }
  const v = G.stepVerdict(verOf([{ index: 0, status: 'unverified', reasons: ['not_retrieved', 'version_unclear', 'something_new'], citations: [cite(), cite({ url: 'javascript:alert(1)' }), cite({ url: 'http://plain.example/' })], checks_before: ['c'], host_evidence: [{ ref: 'E2', text: 'Observed: 0' }] }]), 0);
  assert.deepStrictEqual(v.reasons, ['The official page has not been retrieved yet.', 'The documentation cannot be tied to this host\'s version.', 'something_new']);
  assert.strictEqual(v.citations.length, 1); assert.strictEqual(v.tone, 'b-high'); assert.strictEqual(G.stepVerdict(verOf([{ index: 1, status: 'supported', reasons: [], citations: [cite()] }]), 1).tone, 'b-ok');
  assert.strictEqual(G.stepVerdict(verOf([{ index: 0, status: 'bogus', reasons: [] }]), 0).label, 'Unverified'); assert.strictEqual(G.verdictInfo('conflict')[1], 'Sources conflict or changed');
});

test('the banner counts honestly, says what a source does not prove, and never claims verification that did not happen', async () => {
  const G = await import('../public/guidance.js');
  assert.match(G.verificationBanner(null).text, /unverified/); assert.match(G.verificationBanner({ available: false, reason: 'No documentation check exists for this kind of finding, so every suggestion here is unverified.' }).text, /every suggestion here is unverified/);
  const none = G.verificationBanner(verOf([], { actionable: 2, supported: 0, unverified: 2, conflict: 0, checked_at: '', fetch_enabled: false, state: 'none' }));
  assert.match(none.text, /0 of 2 suggested change\(s\) are documentation-supported/); assert.match(none.text, /switched off/); assert.match(none.text, /does not prove that this host has that configuration/); assert.strictEqual(none.tone, 'rc-warn');
  const part = G.verificationBanner(verOf([], { actionable: 3, supported: 1, unverified: 1, conflict: 1, checked_at: '2026-11-30T10:00:00Z', fetch_enabled: true, state: 'partial' }));
  assert.match(part.text, /1 of 3.*1 have conflicting or changed sources.*1 are unverified.*2026-11-30 10:00 UTC/);
  assert.strictEqual(G.verificationBanner(verOf([], { actionable: 1, supported: 1, unverified: 0, conflict: 0, checked_at: '', fetch_enabled: true, state: 'all' })).tone, '');
  assert.match(G.verificationBanner(verOf([], { actionable: 0, supported: 0, unverified: 0, conflict: 0, state: 'no_actionable' })).text, /nothing to check against documentation/);
  assert.match(G.SUPPORT_LIMIT, /not prove that this host has that configuration, or that applying the action is safe/);
});

test('the panel draws the verdict, the quoted passage, the source check time and the "check before acting" list, as text and with the AI warning kept', () => {
  const src = pub('guidancepanel.js');
  for (const re of [/stepVerdict\(d\.ai_verification/, /Documentation evidence/, /Source checked:/, /Applicability to this host/, /Check before acting on this/, /Host data this step relies on/, /untrusted text/, /G\.AI_NOTE/, /G\.SUPPORT_LIMIT/]) assert.match(src, re, String(re));
  assert.doesNotMatch(src, /innerHTML/); assert.match(src, /\/\^https:/, 'a documentation address is a link only when it is https');
  assert.match(pub('cfgriskpage.js'), /sourcesCard\(d\.sources/);
});
