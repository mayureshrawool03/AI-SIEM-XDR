'use strict';
// Response channel in the console (public/respcmd.js, respcmdpage.js, the hooks in app.js). Pure logic is tested directly; the contract tests read the BACKEND sources so that a state, a refusal code
// or a rejection reason added there without wording here fails this test instead of showing "unknown" to a person. The rendered pages are checked in a real browser (test/live/response_browser.cjs).
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const ROOT = path.join(__dirname, '..', '..');
const read = (...p) => fs.readFileSync(path.join(ROOT, ...p), 'utf8');
const load = () => import('../public/respcmd.js');

test('every state a command can reach has wording, a badge and a meaning', async () => {
  const X = await load();
  const api = read('backend', 'api', 'src', 'respcmd.js'); const queue = read('backend', 'services', 'ingest', 'respqueue.py');
  const states = new Set([...api.matchAll(/state === '([a-z_]+)'|state = '([a-z_]+)'|\['(?:signed|queued)[^\]]*\]/g)].flatMap((m) => [m[1], m[2]]).filter(Boolean));
  for (const s of ['signed', 'queued', 'delivered', 'completed', 'rejected', 'failed', 'expired', 'no_result', 'push_failed']) states.add(s);
  for (const s of states) { const [label, cls, text] = X.stateInfo(s); assert.ok(label && cls.startsWith('b-') && text, 'no wording for ' + s); }
  for (const m of queue.matchAll(/state = "([a-z_]+)"|"state": "([a-z_]+)"|'(queued|delivered|expired|no_result)'/g)) { const s = m[1] || m[2] || m[3]; if (s) assert.ok(X.STATE[s], 'queue state without wording: ' + s); }
  assert.deepStrictEqual(X.stateInfo('weird'), ['weird', 'b-muted', ''], 'an unknown state is shown, never hidden');
  assert.deepStrictEqual(['signed', 'push_failed', 'queued', 'delivered'].map(X.isOpen), [true, true, true, true]); assert.deepStrictEqual(['completed', 'rejected', 'failed', 'expired', 'no_result'].map(X.isOpen), [false, false, false, false, false]);
});

test('every reason a host can give for refusing a command is explained', async () => {
  const X = await load(); const env = read('backend', 'services', 'common', 'siemcommon', 'cmdenv.py'); const q = read('backend', 'services', 'ingest', 'respqueue.py');
  const reasons = env.match(/REASONS = \(([^)]*)\)/)[1].match(/"([a-z_]+)"/g).map((x) => x.replace(/"/g, ''));
  const extra = q.match(/REJECT_REASONS = tuple\(E\.REASONS\) \+ \(([^)]*)\)/)[1].match(/"([a-z_]+)"/g).map((x) => x.replace(/"/g, ''));
  for (const r of [...reasons, ...extra]) assert.ok(X.REJECT_TEXT[r], 'no explanation for the host reason ' + r);
  assert.ok(/not enabled/.test(X.rejectText('action_disabled')) && /owner/.test(X.rejectText('action_disabled')), 'the default refusal says it is the host owner who decides');
  assert.strictEqual(X.rejectText(''), ''); assert.strictEqual(X.rejectText('new_thing'), 'Refused: new_thing');
});

test('every refusal the signer or the API can give has a sentence a person can act on', async () => {
  const X = await load(); const signer = read('backend', 'services', 'signer', 'signer_core.py'); const api = read('backend', 'api', 'src', 'respcmd.js');
  const codes = new Set([...signer.matchAll(/Refused\("([a-z_]+)"/g)].map((m) => m[1]));
  for (const m of api.matchAll(/fail\(\d+, [^;]*?, '([a-z_]+)'\)/g)) codes.add(m[1]);
  for (const c of ['bad_request', 'not_found', 'bad_params', 'signing_failed', 'lookup_failed', 'record_unreadable', 'ingest_unavailable', 'not_a_host']) codes.delete(c);        // generic: shown with the server's own text
  for (const c of codes) assert.ok(X.DISPATCH_TEXT[c], 'no wording for ' + c);
  assert.ok(/different person/.test(X.dispatchText('dispatcher_is_approver')));
  assert.strictEqual(X.dispatchText('mystery', 'server said this'), 'server said this'); assert.strictEqual(X.dispatchText('mystery'), 'The command was not sent.');
});

test('rows of the Response Actions table get the right buttons and a reason when they get none', async () => {
  const X = await load(); const tri = (o) => ({ action: 'collect_triage', status: 'approved', decided_by: 'bob', requested_by: 'alice', ...o });
  const SA = ['read', 'respond', 'dispatch_response', 'investigate']; const AN = ['read', 'respond', 'investigate'];
  assert.deepStrictEqual(X.triageButtons(tri(), SA, 'carol'), { dispatch: true, view: false, why: '' });
  assert.strictEqual(X.triageButtons(tri(), SA, 'bob').why, 'You approved this one: a different person must send it.', 'the approver is told why, though the signer is the one that enforces it');
  const a = X.triageButtons(tri(), AN, 'carol'); assert.deepStrictEqual([a.dispatch, a.view], [false, false]); assert.ok(/dispatch permission/.test(a.why));
  for (const st of ['dispatched', 'completed', 'failed']) assert.deepStrictEqual([X.triageButtons(tri({ status: st }), AN, 'x').dispatch, X.triageButtons(tri({ status: st }), AN, 'x').view], [false, true], st);
  for (const st of ['requested', 'rejected', 'cancelled']) assert.deepStrictEqual(X.triageButtons(tri({ status: st }), SA, 'carol'), { dispatch: false, view: false, why: '' }, st);
  assert.deepStrictEqual(X.triageButtons({ action: 'kill_process', status: 'approved' }, SA, 'c'), { dispatch: false, view: false, why: '' }, 'no other action can be sent');
  assert.deepStrictEqual(X.triageButtons(null, SA, 'c'), { dispatch: false, view: false, why: '' }); assert.strictEqual(X.triageButtons(tri({ status: 'completed' }), [], 'c').view, false);
});

test('the dispatch form needs the exact host id, an approved triage and at least one section, and sends only known sections', async () => {
  const X = await load(); const all = Object.keys(X.SECTIONS); const a = { action: 'collect_triage', status: 'approved', target: 'ag-1a2b' };
  assert.deepStrictEqual(X.dispatchForm(a, 'ag-1a2b', ['tmp', 'processes'], all), { ok: true, problems: [], body: { confirm: 'ag-1a2b', sections: ['processes', 'tmp'] } }, 'sections are sent in the fixed order');
  for (const typed of ['', 'ag-1a2', 'AG-1A2B', ' ag-1a2b', 'ag-1a2b ']) assert.strictEqual(X.dispatchForm(a, typed, all, all).ok, false, JSON.stringify(typed));
  assert.strictEqual(X.dispatchForm(a, 'ag-1a2b', [], all).ok, false); assert.deepStrictEqual(X.dispatchForm(a, 'ag-1a2b', ['shadow', 'evil'], all).body.sections, [], 'an unknown section is dropped, not sent');
  assert.strictEqual(X.dispatchForm({ ...a, status: 'requested' }, 'ag-1a2b', all, all).ok, false); assert.strictEqual(X.dispatchForm({ ...a, action: 'kill_process' }, 'ag-1a2b', all, all).ok, false); assert.strictEqual(X.dispatchForm(null, '', [], all).ok, false);
});

test('the sections and their columns match what the schema and the responder actually produce', async () => {
  const X = await load(); const schema = JSON.parse(read('backend', 'schemas', 'event.v1.json'));
  assert.deepStrictEqual(Object.keys(X.SECTIONS).sort(), [...schema.definitions.response_result.properties.section.enum].sort());
  assert.deepStrictEqual(Object.keys(X.SECTIONS).sort(), [...read('backend', 'services', 'common', 'siemcommon', 'cmdenv.py').match(/TRIAGE_SECTIONS = \(([^)]*)\)/)[1].matchAll(/"(\w+)"/g)].map((m) => m[1]).sort());
  for (const [k, s] of Object.entries(X.SECTIONS)) { assert.ok(s.title && s.note && s.cols.length >= 4, k); assert.strictEqual(new Set(s.cols.map((c) => c[0])).size, s.cols.length, 'duplicate column in ' + k); }
  assert.deepStrictEqual(X.sectionMeta('weird'), { title: 'weird', note: '', cols: [] });
});

test('cells are plain text, booleans in words, and empty values are a dash', async () => {
  const X = await load();
  assert.deepStrictEqual([true, false, null, undefined, '', 0, 'x', '<img src=x onerror=alert(1)>'].map(X.cell), ['yes', 'no', '—', '—', '—', '0', 'x', '<img src=x onerror=alert(1)>']);
});

test('a section says plainly when it is incomplete, truncated or had rows dropped', async () => {
  const X = await load(); const s = (o) => ({ row_count: 3, complete: true, truncated: false, dropped_rows: 0, chunks: 1, received: 1, ...o });
  assert.strictEqual(X.sectionStatus(s()), '3 rows'); assert.strictEqual(X.sectionStatus(s({ row_count: 1 })), '1 row');
  assert.ok(/INCOMPLETE: 2 of 3 parts arrived/.test(X.sectionStatus(s({ complete: false, received: 2, chunks: 3 }))));
  assert.ok(/the host had more than it sent/.test(X.sectionStatus(s({ truncated: true })))); assert.ok(/4 row\(s\) were dropped to fit/.test(X.sectionStatus(s({ truncated: true, dropped_rows: 4 }))));
});

test('the countdown never goes negative and the install line carries the token exactly once', async () => {
  const X = await load(); assert.deepStrictEqual([X.secondsLeft(1000, 990000), X.secondsLeft(1000, 1000000), X.secondsLeft(1000, 2000000)], [10, 0, 0]);
  const line = X.installLine('enr_ABC'); assert.strictEqual(line.split('enr_ABC').length, 2); assert.ok(line.includes('--enroll enr_ABC') && line.includes('/etc/kavach-responder/config.json'));
});

test('the channel summary is honest about off, unreachable and half-configured states', async () => {
  const X = await load(); const on = { dispatch_enabled: true, signer: { configured: true, reachable: true, dispatch_enabled: true }, responders: 2 };
  assert.deepStrictEqual(X.channelSummary(on).slice(0, 2), ['ok', 'Sending host triage is on.']); assert.ok(X.channelSummary(on)[2].includes('2 responders enrolled.'));
  assert.strictEqual(X.channelSummary({ ...on, responders: 1 })[2][0], '1 responder enrolled.');
  assert.strictEqual(X.channelSummary({ ...on, dispatch_enabled: false })[0], 'muted'); assert.ok(/switched off/.test(X.channelSummary({ ...on, dispatch_enabled: false })[1]));
  assert.deepStrictEqual(X.channelSummary({ ...on, signer: { configured: true, reachable: false } }).slice(0, 2), ['warn', 'Sending is on, but the signer is not available.']);
  assert.strictEqual(X.channelSummary({ ...on, signer: { configured: false, reachable: false } })[0], 'warn');
  assert.deepStrictEqual(X.channelSummary({ ...on, signer: { ...on.signer, dispatch_enabled: false } }).slice(0, 2), ['warn', 'Sending is on in the API but off in the signer.']);
  assert.ok(X.channelSummary({ ...on, responders: null })[2].some((t) => /unknown/.test(t))); assert.strictEqual(X.channelSummary(null)[0], 'muted');
});

test('the new action statuses have a label and a badge in the table', async () => {
  const X = await load(); for (const s of ['dispatched', 'failed']) assert.ok(X.RA_BADGE_EXTRA[s].startsWith('b-') && X.RA_LABEL_EXTRA[s]);
  const app = read('frontend', 'public', 'app.js'); assert.ok(/\.\.\.RC\.RA_BADGE_EXTRA/.test(app) && /\.\.\.RC\.RA_LABEL_EXTRA/.test(app));
});

test('the page code only builds text nodes and only calls the documented routes', () => {
  const src = read('frontend', 'public', 'respcmdpage.js') + read('frontend', 'public', 'respcmd.js');
  assert.ok(!/innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(|new Function|srcdoc|dangerouslySet/.test(src));
  const routes = [...src.matchAll(/api\(`?'?(\/response\/[^'`)?]*)/g)].map((m) => m[1].replace(/\$\{[^}]*\}/g, ':id'));
  assert.ok(routes.length >= 5); const backend = read('backend', 'api', 'src', 'routes', 'response.js');
  for (const r of new Set(routes)) { const pat = r.replace(/:id/g, ':id'); assert.ok(backend.includes("'" + pat + "'") || backend.includes("'" + pat.replace(/\/$/, '') + "'"), 'the console calls a route the API does not have: ' + r); }
});

test('app.js wires the channel panel, the dispatch and view buttons, and the request suggestion', () => {
  const app = read('frontend', 'public', 'app.js');
  for (const needle of ["import { responseChannelPanel, dispatchModal, commandModal } from './respcmdpage.js'", 'responseChannelPanel(RC_UI)', "act('Send to host…'", "act('Host triage…'", "recs.push(['collect_triage', a.asset_id])", "['dispatched', 'Sent to the host']", 'const RC_UI = { can,']) assert.ok(app.includes(needle), needle);
  assert.ok(!/KAVACH never carries an action out\./.test(app), 'the old blanket statement is no longer true and must not remain');
});

test('the console uses permission names that exist', () => {
  const auth = read('backend', 'api', 'src', 'auth.js'); const src = read('frontend', 'public', 'respcmdpage.js') + read('frontend', 'public', 'respcmd.js');
  for (const m of src.matchAll(/(?:can|has)\('([a-z_]+)'\)/g)) assert.ok(auth.includes("'" + m[1] + "'"), 'unknown permission ' + m[1]);
});

test('a note from the host is shown only when it says something the console does not already say', async () => {
  const X = await load();
  for (const n of ['password hashes are never read', 'keys are never sent: only their SHA256 fingerprints', 'names, sizes and times only: no file contents', 'job commands are shown with secrets redacted; unit files and at jobs are listed by name only', '', null, undefined]) assert.strictEqual(X.hostNote(n), '', String(n));
  assert.strictEqual(X.hostNote('1 TIME_WAIT sockets were not listed'), '1 TIME_WAIT sockets were not listed'); assert.strictEqual(X.hostNote('no processes could be read (is /proc available?)'), 'no processes could be read (is /proc available?)');
});
