'use strict';
// Incident investigation page (public/investigation.js, investigationpage.js and their wiring): direct navigation and URL state, unavailable values, the wording of outcome vs compromise,
// analyst-action rules, and the safety wording. Pure functions and source checks, like the other console tests.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const load = () => import('../public/investigation.js');
const nav = () => import('../public/nav.js');
const pub = (f) => fs.readFileSync(path.join(__dirname, '..', 'public', f), 'utf8');

test('every section has its own address that keeps the incident and its filters, so a link opens exactly that view and Back/Forward move between views', async () => {
  const I = await load();
  assert.deepStrictEqual(I.TAB_IDS, ['overview', 'evidence', 'timeline', 'network', 'blast', 'detections', 'assets', 'ai', 'actions', 'events']);
  assert.strictEqual(I.incidentHref('inc-1'), '#/incident?id=inc-1'); assert.strictEqual(I.incidentHref('inc-1', 'timeline', { kind: 'analyst' }), '#/incident?id=inc-1&tab=timeline&kind=analyst'); assert.strictEqual(I.incidentHref('inc-1', 'events', { offset: 25 }), '#/incident?id=inc-1&tab=events&offset=25');
  for (const [tab, extra] of [['overview', {}], ['evidence', { q: 'ssh' }], ['timeline', { kind: 'detection' }], ['network', {}], ['detections', { q: 'brute' }], ['assets', {}], ['ai', {}], ['actions', {}], ['events', { offset: 25 }]]) {
    const [, q] = I.incidentHref('inc-1', tab, extra).split('?'); const f = I.filtersOf(Object.fromEntries(new URLSearchParams(q)));
    assert.strictEqual(f.id, 'inc-1', tab); assert.strictEqual(f.tab, tab, tab); for (const [k, v] of Object.entries(extra)) assert.strictEqual(f[k], v, tab + k);
  }
});
test('the address is sanitised: an edited link cannot send an unchecked id, section, filter or time', async () => {
  const I = await load();
  assert.strictEqual(I.filtersOf({ id: 'inc 1; DROP' }).id, ''); assert.strictEqual(I.filtersOf({ open: 'inc-9' }).id, 'inc-9', 'the older ?open= address still names the incident'); assert.strictEqual(I.filtersOf({ id: 'inc-1', tab: 'nope' }).tab, 'overview'); assert.strictEqual(I.filtersOf({ id: 'inc-1', kind: 'bogus' }).kind, '');
  assert.strictEqual(I.filtersOf({ id: 'i', from: 'yesterday' }).from, ''); assert.strictEqual(I.filtersOf({ id: 'i', from: '2026-11-26T10:00:00.000Z' }).from, '2026-11-26T10:00:00.000Z'); assert.strictEqual(I.filtersOf({ id: 'i', offset: '-4' }).offset, 0); assert.strictEqual(I.filtersOf({ id: 'i', q: 'x'.repeat(300) }).q.length, 80);
  assert.strictEqual(I.safeLink('#/event?index=events&id=ev-1'), '#/event?index=events&id=ev-1'); for (const bad of ['javascript:alert(1)', 'https://evil.example', '//evil', '#/x?<b>', '']) assert.strictEqual(I.safeLink(bad), '#/incidents', bad);
});
test('old incident links (Slack, reports, the list) are redirected to the investigation page and keep their filters', async () => {
  const N = await nav();
  assert.deepStrictEqual(N.movedRoute('incidents', { open: 'inc-1' }), { page: 'incident', f: { id: 'inc-1' } }); assert.deepStrictEqual(N.movedRoute('incidents', { open: 'inc-1', tab: 'timeline', kind: 'analyst' }), { page: 'incident', f: { id: 'inc-1', tab: 'timeline', kind: 'analyst' } });
  assert.strictEqual(N.movedRoute('incidents', { status: 'open' }), null, 'the list itself is not redirected');
});
test('an unavailable value is shown as unavailable with the reason, never as a blank or a guess', async () => {
  const I = await load();
  assert.deepStrictEqual(I.valueOf({ value: null, why: 'No source address is recorded.' }), { text: 'Unavailable', unavailable: true, note: 'No source address is recorded.' }); assert.strictEqual(I.valueOf({ value: '' }).unavailable, true); assert.strictEqual(I.valueOf(undefined).unavailable, true);
  assert.deepStrictEqual(I.valueOf({ value: 'inbound', basis: 'inferred from the address ranges' }, (x) => x.toUpperCase()), { text: 'INBOUND', unavailable: false, note: 'inferred from the address ranges' }); assert.strictEqual(I.durationText(null), 'not available'); assert.strictEqual(I.durationText(2100), '35 minutes'); assert.strictEqual(I.durationText(7200), '2 hours'); assert.strictEqual(I.durationText(86400 * 3), '3 days');
});
test('the outcome sentence says attempt observed, blocked, allowed or unknown from the firewall record alone, and never mentions compromise', async () => {
  const I = await load();
  for (const [state, re] of [['blocked', /was blocked/], ['allowed', /allowed through/], ['mixed', /some of it was blocked and some allowed/], ['unknown', /outcome is unknown/]]) { const t = I.outcomeLine({ state }); assert.match(t, /^Attempt observed\./); assert.match(t, re); assert.ok(!/compromis|succeed|breach/i.test(t), t); }
  assert.match(I.outcomeLine(null), /outcome is unknown/);
  assert.notStrictEqual(I.FIREWALL_LABEL.unknown, I.FIREWALL_LABEL.blocked); assert.match(I.CONCEPT_HELP.risk, /not a probability, and not an outcome/); assert.match(I.CONCEPT_HELP.compromise, /Only an analyst can conclude this/); assert.match(I.CONCEPT_HELP.confidence, /Not a probability and not an outcome/);
  assert.strictEqual(new Set(Object.values(I.CONCEPT_HELP)).size, 5, 'severity, risk, confidence, firewall outcome and compromise are five separate concepts');
});
test('analyst actions ask for what the server will require: reasons, notes, and the analyst\'s own confirmation to confirm an attack', async () => {
  const I = await load();
  assert.match(I.actionProblem('conclude', { note: 'long enough note here' }), /Choose a conclusion/); assert.match(I.actionProblem('conclude', { conclusion: 'benign', note: 'abc' }), /at least 5 characters/); assert.strictEqual(I.actionProblem('conclude', { conclusion: 'suspicious', note: 'worth a look' }), '');
  assert.match(I.actionProblem('conclude', { conclusion: 'attack_confirmed', note: 'too short' }), /at least 15 characters/); assert.match(I.actionProblem('conclude', { conclusion: 'attack_confirmed', note: 'EDR shows the implant on web-01' }), /own conclusion, not a system finding/); assert.strictEqual(I.actionProblem('conclude', { conclusion: 'attack_confirmed', note: 'EDR shows the implant on web-01', confirm: true }), '');
  assert.match(I.actionProblem('dismiss', { note: 'scanner' }), /Choose a reason/); assert.strictEqual(I.actionProblem('dismiss', { reason: 'false_positive', note: 'internal scanner' }), ''); assert.match(I.actionProblem('resolve', { note: '' }), /at least 5/); assert.match(I.actionProblem('note', { note: 'ab' }), /at least 5/);
  for (const a of ['acknowledge', 'review', 'assign', 'set_due', 'reopen']) assert.strictEqual(I.actionProblem(a, { note: '' }), '', a + ' needs no note');
  assert.deepStrictEqual(I.actionBody('conclude', { conclusion: 'attack_confirmed', note: ' EDR shows the implant ', confirm: true }), { action: 'conclude', note: 'EDR shows the implant', data: { conclusion: 'attack_confirmed' }, confirm: true });
  assert.deepStrictEqual(I.actionBody('conclude', { conclusion: 'benign', note: 'expected scan' }), { action: 'conclude', note: 'expected scan', data: { conclusion: 'benign' } }); assert.deepStrictEqual(I.actionBody('dismiss', { reason: 'benign', note: 'patching' }), { action: 'dismiss', note: 'patching', reason: 'benign' });
  assert.deepStrictEqual(I.actionBody('assign', { assignee: 'bob' }).data, { assignee: 'bob' }); assert.match(I.ACTION_HELP.conclude, /YOUR conclusion.*separate from the AI assessment, the severity and the risk/); assert.match(I.CONCLUSION_LABEL.attack_confirmed, /Confirm attack/);
});
test('a decision is shown beside what the evidence looked like then, and says when it has changed since', async () => {
  const I = await load(); const snap = { evidence_hash: 'h0', alert_count: 3, last_ts: '2026-11-26T11:30:00.000Z' };
  assert.match(I.snapshotNote(snap, { evidence_hash: 'h0', alert_count: 3 }), /Made against 3 alerts \(latest 2026-11-26 11:30 UTC\); the evidence has not changed since/); assert.match(I.snapshotNote(snap, { evidence_hash: 'h1', alert_count: 7 }), /the evidence has changed since \(now 7 alerts\)/); assert.strictEqual(I.snapshotNote(null, {}), '');
});
test('notifications: only a confirmed delivery has a delivery time and the wording never overstates', async () => {
  const I = await load(); assert.strictEqual(I.NOTIFICATION_TONE.delivered, 'b-ok'); for (const s of ['failed', 'gave_up']) assert.strictEqual(I.NOTIFICATION_TONE[s], 'b-critical'); assert.notStrictEqual(I.NOTIFICATION_TONE.queued, I.NOTIFICATION_TONE.delivered); assert.notStrictEqual(I.NOTIFICATION_TONE.unconfirmed, I.NOTIFICATION_TONE.delivered);
  const page = pub('investigationpage.js'); assert.match(page, /Delivered means the provider \(Slack\) confirmed it\. A queued, failed or unconfirmed message is never counted as sent/); assert.match(page, /n\.confirmed \? when\(n\.delivered_at\) : h\('span', \{ class: 'muted' \}, 'not confirmed'\)/);
});
test('the AI assessment is separate and says so; an unavailable or invalid analysis leaves the rest usable', async () => {
  const I = await load(); assert.match(I.AI_SEPARATE, /cannot change the severity, risk, confidence, firewall outcome, status or any analyst conclusion, send a notification or run an action/); assert.notStrictEqual(I.AI_STATUS_TONE.unavailable, I.AI_STATUS_TONE.ok);
  const page = pub('investigationpage.js'); for (const w of ['Summary (hypothesis)', 'withheld by the page', 'Investigative questions', 'Evidence gaps', 'Analyse this incident', 'Techniques mapped by the detection rules', 'AI_SEPARATE', 'a.status !== \'ok\'']) assert.ok(page.includes(w), w);
  assert.match(page, /Sources for the techniques are the links above; the model gives no other source/);
});
test('all ten sections are built, and the console routes to them with a title', () => {
  const page = pub('investigationpage.js'); const app = pub('app.js');
  for (const fn of ['overviewView', 'evidenceView', 'timelineView', 'networkView', 'detectionsView', 'assetsView', 'aiView', 'actionsView', 'eventsView']) assert.ok(new RegExp(`function ${fn}\\(`).test(page), fn);
  assert.match(page, /overview: overviewView, evidence: evidenceView, timeline: timelineView, network: networkView, blast: \(d, c, ui\) => blastView\(d, c, \{ \.\.\.ui, entityHref: [^\n]*?\}\), detections: detectionsView, assets: assetsView, ai: aiView, actions: actionsView, events: eventsView/);
  assert.match(app, /incident: \(f\) => incidentInvestigation\(f, INV_UI\)/); assert.match(app, /incident: 'Incident investigation'/); assert.match(app, /if \(f\.open\) return incidentInvestigation\(f, INV_UI\)/); assert.ok(!/function incidentView\(|function incidentPage\(/.test(app), 'the superseded single-page view is gone');
  assert.match(page, /href: I\.incidentHref\(c\.id, id\)/, 'the section tabs are real links, so each is a history entry'); assert.match(page, /\/incident\/\$\{encodeURIComponent\(c\.id\)\}\/\$\{c\.tab\}/);
});
test('the page never acts on a system, and raw or model text is only ever put in as text', () => {
  const page = pub('investigationpage.js'); assert.ok(!/innerHTML|insertAdjacentHTML|document\.write|eval\(/.test(page)); assert.ok(!/\/response\/|block_ip|isolate_host|disable_account/.test(page), 'no response action is requested from this page');
  assert.match(page, /Nothing on this page blocks traffic|link\(d\.response_page, 'Open Response Actions'\)/); assert.match(page, /api\(`\/incidents\/\$\{encodeURIComponent\(hd\.incident_id\)\}\/actions`, \{ method: 'POST', body: I\.actionBody/);
  assert.match(page, /I'? ?confirm this is my own conclusion|I confirm this is my own conclusion/);
  const post = [...page.matchAll(/method: 'POST'/g)].length; assert.strictEqual(post, 2, 'the only writes are an analyst action and the request for an AI analysis');
});

test('the overview concept cards sit in balanced columns, an empty list prints nothing, and a formula never wraps', () => {
  const page = pub('investigationpage.js'); const css = pub('style.css');
  assert.match(page, /class: 'ev-cols' \},\s+h\('div', \{ class: 'ev-col' \},\s+concept\('Severity'/); assert.match(page, /card\('Evidence summary'/); assert.match(css, /\.ev-cols \{ display: grid; grid-template-columns: repeat\(2/); assert.match(css, /\.ev-cols \{ grid-template-columns: minmax\(0, 1fr\); \}/); assert.doesNotMatch(css, /\.ev-cols \{[^}]*column-count/);
  assert.match(page, /none === '' \? null : muted\(none \|\| 'None\.'\)/, 'list(xs, "") prints nothing instead of "None."'); assert.match(page, /style: \{ whiteSpace: 'nowrap' \} \}, p\.formula\)/);
});

test('the overview columns close before the cards that follow them: those are not nested inside the column grid', () => {
  const lines = pub('investigationpage.js').split('\n'); const start = lines.findIndex((l) => /out\.append\(h\('div', \{ class: 'ev-cols' \},/.test(l)); assert.ok(start > 0);
  const end = lines.findIndex((l, i) => i > start && /^\s*out\.append\(card\('Outcome and next step'/.test(l)); assert.ok(end > start);
  const code = lines.slice(start, end).join('\n').replace(/`(?:\\.|[^`\\])*`|'(?:\\.|[^'\\])*'/g, '""');          // strings and templates removed, so only code parentheses count
  let depth = 0; for (const ch of code) { if (ch === '(') depth++; else if (ch === ')') depth--; }
  assert.equal(depth, 0, 'the statement that builds the two columns is balanced: the next card is a separate statement');
  assert.equal((lines.slice(start, end).join('\n').match(/class: 'ev-col'/g) || []).length, 2);
});
