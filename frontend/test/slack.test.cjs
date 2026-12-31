'use strict';
const test = require('node:test');
const assert = require('node:assert');
const path = require('node:path');
const load = () => import(path.join(__dirname, '..', 'public', 'slack.js'));
const limits = { cooldown_hours: [1, 168], max_per_hour: [1, 200] };
const form = { enabled: true, notify_updates: true, min_severity: 'high', categories: ['incident'], cooldown_hours: '12', max_per_hour: '20' };

test('the form refuses bad numbers and an empty choice', async () => {
  const S = await load();
  assert.equal(S.readForm(form, limits).settings.cooldown_hours, 12);
  for (const bad of [{ cooldown_hours: '' }, { cooldown_hours: '0' }, { max_per_hour: '1.5' }, { max_per_hour: '999' }, { categories: [] }]) assert.ok(S.readForm({ ...form, ...bad }, limits).error, JSON.stringify(bad));
  assert.ok(S.readForm({ ...form, enabled: false, categories: [] }, limits).settings);
});

test('the review says what switching on and off does', async () => {
  const S = await load(); const cats = { incident: 'Open incident', response: 'Pending response' };
  const after = S.readForm(form, limits).settings;
  const on = S.reviewLines({ enabled: false }, after, '#team-secops', cats).join(' ');
  assert.match(on, /already exist are recorded and not posted/); assert.match(on, /#team-secops/); assert.match(on, /Open incident/);
  assert.match(S.reviewLines({ enabled: true }, { ...after, enabled: false }, '#c', cats).join(' '), /switched OFF/);
});

test('connection and check wording never claims more than is known', async () => {
  const S = await load();
  assert.equal(S.connectionText(null, 'down').text, 'down');
  assert.match(S.connectionText({ configured: false, reason: 'NOTIFY_SLACK_WEBHOOK_URL is not set' }).text, /not set up/);
  assert.equal(S.connectionText({ configured: true, worker_running: false }).tone, 'bad');
  assert.match(S.connectionText({ configured: true, worker_running: true }).text, /test message/);
  assert.match(S.checkText(null), /No check has run/);
  assert.match(S.checkText({ ok: false, error: 'boom' }), /did not finish: boom/);
  assert.match(S.checkText({ ok: true, enabled: true, checked: 3, queued: 1, unread_sources: ['Vulnerabilities'] }), /Could not read: Vulnerabilities/);
  assert.equal(S.statusLabel('constructor'), 'constructor'); assert.equal(S.statusTone('__proto__'), 'b-muted');
  assert.match(S.loadError({ status: 404 }), /deploy the new API image/);
});

test('the announce form is validated, never adjusted, and its answers are explained', async () => {
  const S = await load(); const cats = { vulnerability: 'Vulnerability', incident: 'Incident' };
  assert.deepStrictEqual(S.readAnnounce({ min_severity: 'critical', limit: '5', categories: ['vulnerability', 'vulnerability', 'nope'] }, cats).value, { min_severity: 'critical', categories: ['vulnerability'], limit: 5 });
  for (const bad of [{ min_severity: '', limit: '5', categories: ['vulnerability'] }, { min_severity: 'high', limit: '0', categories: ['vulnerability'] }, { min_severity: 'high', limit: '51', categories: ['vulnerability'] },
    { min_severity: 'high', limit: '1.5', categories: ['vulnerability'] }, { min_severity: 'high', limit: '5', categories: [] }, { min_severity: 'high', limit: '5', categories: ['nope'] }]) assert.ok(S.readAnnounce(bad, cats).error, JSON.stringify(bad));
  assert.match(S.announceText({ would_announce: 3, announce_held: 2 }, true), /3 message\(s\) would be posted, 2 more would be held back.*Nothing was posted or recorded/);
  assert.match(S.announceText({ queued: 4 }, false), /4 message\(s\) queued\. Each finding is announced once/);
  assert.match(S.announceText({ ok: false, error: 'switched off' }, false), /^Not done: switched off/);
});

test('AI suggestion alerts: the form value is validated, reviewed in plain words, and the last check is summarised without claiming more than it did', async () => {
  const SL = await import('../public/slack.js'); const limits = { cooldown_hours: [1, 168], max_per_hour: [1, 200] };
  const base = { enabled: false, notify_updates: true, min_severity: 'high', categories: [], cooldown_hours: '12', max_per_hour: '20' };
  assert.deepStrictEqual(SL.readForm({ ...base, ai_suggestions: { enabled: true, min_severity: 'low' } }, limits).settings.ai_suggestions, { enabled: true, min_severity: 'low' });
  assert.ok(SL.readForm({ ...base, ai_suggestions: { enabled: true, min_severity: 'urgent' } }, limits).error); assert.strictEqual(SL.readForm(base, limits).settings.ai_suggestions, undefined);
  const lines = SL.reviewLines({}, { ...SL.readForm({ ...base, ai_suggestions: { enabled: true, min_severity: 'high' } }, limits).settings }, '#secops', {}).join(' ');
  assert.match(lines, /AI suggestion alerts will be switched ON/); assert.match(lines, /local model/); assert.match(lines, /nothing is applied automatically/);
  assert.match(SL.aiSuggestionCheckText({ ok: true, candidates: 5, ready: 2, queued: 2, already_sent: 0, started: 3, blocked: 1 }), /5 finding\(s\) at the threshold.*2 with a ready suggestion.*3 suggestion\(s\) started.*1 blocked/);
  assert.match(SL.aiSuggestionCheckText({ ok: false, error: 'x' }), /did not finish: x/); assert.match(SL.aiSuggestionCheckText(null), /No AI suggestion check/); assert.strictEqual(SL.KIND_LABEL.cfgrisk_ai, 'AI suggestion');
});
