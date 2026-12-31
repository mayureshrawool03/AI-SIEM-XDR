'use strict';
// AI suggestions of Server Configuration Risk findings handed to the Slack sender (src/notify/aisuggest.js): which findings, how many model jobs, what is sent. No database, no model, no Slack.
const test = require('node:test');
const assert = require('node:assert');
const model = require('../src/cfgrisk/model');
const AI = require('../src/cfgrisk/ai');
const S = require('../src/notify/aisuggest');
const N = require('../src/notify/findings');

const NOW = Date.parse('2026-11-30T12:00:00Z'); const at = (h) => new Date(NOW - h * 3600000).toISOString();
const host = (id, os = 'Ubuntu') => ({ asset_id: id, hostname: id + '.lan', os_name: os, os_version: '22.04', synthetic: 0 });
const cfg = (o = {}) => ({ id: 'CFG-' + 'a'.repeat(20), scope: 'server', state: 'failing', state_text: 'Failing', asset_id: 'h1', check_id: 'LNX-SSH-001', title: 'SSH allows empty passwords', severity: 'critical', observed: 'yes', expected: 'no', setting: 'sshd.permitemptypasswords', last_failed: at(1), last_observed: at(1), first_seen: at(30), os: { verified: true, name: 'Ubuntu' }, ...o });
const ctx = (o = {}) => ({ hosts: [host('h1')], attrs: new Map(), configFindings: [], configAt: new Map([['h1', at(1)]]), configReadable: true, portRows: [], portAt: new Map([['h1', at(0.2)]]), portsReadable: true, vulnRows: [], softwareAt: new Map([['h1', at(2)]]), vulnReadable: true,
  agents: new Map([['h1', { asset_id: 'h1', has_tls: 1, tls_enabled: 1, has_collectors: 1, collectors: ['logs'], reported_at: at(0.1).replace('T', ' ').slice(0, 23) }]]), agentsReadable: true, ...o });
const assembled = (c) => ({ ...model.assemble(c, NOW), notes: [], sources: { config: true, ports: true, vulnerabilities: true, agents: true, attributes: true } });
const SAVED = (extra = {}) => ({ result: { explanation: 'e', steps: [{ text: 's', refs: ['E2'], phase: 'apply' }], uncertainty: 'u', missing_context: ['m'] }, model: 'qwen2.5:3b', ts: at(0), ...extra });

function deps(a, { saved = new Map(), plans = new Map() } = {}) {
  const calls = { read: [], start: [], peek: [] };
  return { calls, cache: { records: new Map(), storage: 'memory' }, read: async (o) => { calls.read.push(o); return a; },
    guidance: { peek: async (subject, hash) => { calls.peek.push(subject); return { plan: plans.get(subject) || { action: 'start' }, saved: saved.get(subject) || null }; },
      start: async (req, subject, kind, ev) => { calls.start.push({ subject, kind, user: req.user.name, auto: req.body.auto, hash: ev.hash }); return { status: 'running' }; } } };
}
const poster = () => { const sent = []; const post = async (path, body) => { sent.push({ path, body }); return { ok: true, body: { ok: true, queued: body.findings.length, already_sent: 0, eligible: body.findings.length } }; }; return { sent, post }; };

test('the setting validates strictly and an older console keeps what is saved', () => {
  assert.deepStrictEqual(S.validate(undefined, { enabled: true, min_severity: 'low' }).value, { enabled: true, min_severity: 'low' });
  assert.deepStrictEqual(S.validate({ enabled: true, min_severity: 'medium' }).value, { enabled: true, min_severity: 'medium' });
  for (const bad of [{ enabled: 'yes', min_severity: 'high' }, { enabled: true, min_severity: 'urgent' }, { enabled: true }, 5]) assert.ok(S.validate(bad).error, JSON.stringify(bad));
  assert.deepStrictEqual(S.DEFAULTS, { enabled: false, min_severity: 'high' });
  const v = N.validateSettings({ enabled: false, notify_updates: true, min_severity: 'high', categories: [], cooldown_hours: 12, max_per_hour: 20, ai_suggestions: { enabled: true, min_severity: 'low' } }, N.DEFAULTS);
  assert.deepStrictEqual(v.value.ai_suggestions, { enabled: true, min_severity: 'low' });
  assert.deepStrictEqual(N.validateSettings({ enabled: false, notify_updates: true, min_severity: 'high', categories: [], cooldown_hours: 12, max_per_hour: 20 }, N.DEFAULTS).value.ai_suggestions, { enabled: false, min_severity: 'high' });
});

test('findings with a saved suggestion for the CURRENT evidence are handed over; the rest start a few model jobs at a time, highest points first', async () => {
  const a = assembled(ctx({ configFindings: [cfg(), cfg({ check_id: 'LNX-SSH-002', severity: 'high' }), cfg({ check_id: 'LNX-PERM-001', severity: 'critical' }), cfg({ check_id: 'WIN-CFG-001', severity: 'high' }), cfg({ check_id: 'WIN-CFG-002', severity: 'high' })] }));
  const ids = a.findings.map((f) => f.id); assert.strictEqual(ids.length, 5);
  const saved = new Map([[AI.subjectOf(ids[0]), SAVED()]]);
  const d = deps(a, { saved }); const { sent, post } = poster();
  const out = await S.handOver(post, { min_severity: 'high' }, NOW, d);
  assert.strictEqual(out.ok, true); assert.strictEqual(out.candidates, 5); assert.strictEqual(out.ready, 1); assert.strictEqual(out.started, S.MAX_START); assert.strictEqual(out.waiting, 1);
  assert.strictEqual(d.calls.start.length, 3); assert.ok(d.calls.start.every((c) => c.kind === 'configuration' && c.user === 'system:slack-ai-suggestions' && c.auto === true));
  assert.deepStrictEqual(d.calls.read, [{ demo: 'hide' }], 'demo data is never sent');
  assert.strictEqual(sent.length, 1); assert.strictEqual(sent[0].path, '/v1/notify/cfgrisk-ai'); assert.strictEqual(sent[0].body.findings.length, 1);
  assert.strictEqual(d.calls.peek[0], AI.subjectOf(ids[0]), 'highest points are looked at first');
});

test('the record holds verified product data, the saved suggestion and registered documentation only, and nothing a suggestion could not use', async () => {
  const a = assembled(ctx({ configFindings: [cfg({ observed: 'password=hunter2' })] })); const f = a.findings[0];
  const d = deps(a, { saved: new Map([[AI.subjectOf(f.id), SAVED({ result: { explanation: 'e', steps: [{ text: 's', refs: ['E2'], phase: 'apply', extra: 'x' }], uncertainty: 'u', missing_context: [], secret: 'z' }, secrets: 'nope' })]]) });
  const { sent, post } = poster(); await S.handOver(post, { min_severity: 'low' }, NOW, d);
  const r = sent[0].body.findings[0];
  assert.deepStrictEqual(Object.keys(r).sort(), ['category_label', 'docs', 'evidence_hash', 'evidence_source', 'expected', 'host', 'host_score', 'id', 'kind_label', 'last_checked', 'model', 'observed', 'os', 'path', 'severity', 'suggestion', 'title', 'verification'].sort());
  assert.deepStrictEqual(Object.keys(r.suggestion).sort(), ['explanation', 'missing_context', 'steps', 'uncertainty']); assert.deepStrictEqual(Object.keys(r.suggestion.steps[0]).sort(), ['refs', 'text']);
  assert.match(r.evidence_hash, /^[0-9a-f]{16}$/); assert.strictEqual(r.path, `#/config-risk?finding=${f.id}`); assert.ok(r.docs.length >= 1 && r.docs.every((x) => /^https:\/\//.test(x.url)));
  assert.ok(!/hunter2/.test(JSON.stringify(r)), 'secret-looking values are masked before they leave the API');
  assert.strictEqual(r.host_score, a.hosts[0].score);
});

test('the threshold decides, only open confirmed findings count, and checks that could not run are never sent', async () => {
  const a = assembled(ctx({ configFindings: [cfg({ severity: 'critical' }), cfg({ check_id: 'LNX-SSH-002', severity: 'medium' }), cfg({ check_id: 'LNX-PERM-001', state: 'stale', state_text: 'old' })] }));
  for (const [min, n] of [['critical', 1], ['high', 1], ['medium', 2], ['low', 2]]) { const d = deps(a); const out = await S.handOver(poster().post, { min_severity: min }, NOW, d); assert.strictEqual(out.candidates, n, min); }
  assert.ok(a.not_run.length >= 1);
});

test('a job that is running, backing off or blocked is counted, not restarted; unreadable evidence and a failing sender are reported, not hidden', async () => {
  const a = assembled(ctx({ configFindings: [cfg(), cfg({ check_id: 'LNX-SSH-002', severity: 'high' }), cfg({ check_id: 'LNX-PERM-001', severity: 'critical' })] }));
  const [x, y, z] = a.findings.map((f) => AI.subjectOf(f.id));
  const d = deps(a, { plans: new Map([[x, { action: 'wait' }], [y, { action: 'backoff' }], [z, { action: 'blocked' }]]) });
  const out = await S.handOver(poster().post, { min_severity: 'high' }, NOW, d);
  assert.deepStrictEqual([out.waiting, out.backoff, out.blocked, out.started, out.queued], [1, 1, 1, 0, 0]); assert.strictEqual(d.calls.start.length, 0);
  const none = await S.handOver(poster().post, { min_severity: 'high' }, NOW, deps({ ...a, sources: { config: false, ports: false, vulnerabilities: false, agents: false } }));
  assert.strictEqual(none.ok, false); assert.match(none.error, /no evidence source/);
  const ready = deps(a, { saved: new Map([[x, SAVED()]]) });
  const bad = await S.handOver(async () => ({ ok: false, error: 'the AI service could not be reached' }), { min_severity: 'high' }, NOW, ready);
  assert.deepStrictEqual([bad.ok, bad.error], [false, 'the AI service could not be reached']);
  const refused = await S.handOver(async () => ({ ok: true, body: { ok: false, error: 'Slack is not set up' } }), { min_severity: 'high' }, NOW, ready); assert.strictEqual(refused.ok, false);
});

test('a changed evidence version is a different record, so a stale suggestion is never re-sent as current', async () => {
  const a = assembled(ctx({ configFindings: [cfg()] })); const f = a.findings[0]; const x = await AI.loadFinding(a, f.id, NOW, { records: new Map(), storage: 'memory' });
  const peeks = []; const d = deps(a); d.guidance.peek = async (subject, hash) => { peeks.push(hash); return { plan: { action: 'start' }, saved: null }; };
  await S.handOver(poster().post, { min_severity: 'high' }, NOW, d);
  assert.deepStrictEqual(peeks, [x.evidence.hash]);
  const b = assembled(ctx({ configFindings: [cfg({ observed: 'no, but changed' })] })); const y = await AI.loadFinding(b, b.findings[0].id, NOW, { records: new Map(), storage: 'memory' });
  assert.notStrictEqual(x.evidence.hash, y.evidence.hash);
});

test('a finished suggestion is posted even when its finding ranks far below the first few, while new model jobs stay capped', async () => {
  const many = Array.from({ length: 80 }, (_, i) => cfg({ asset_id: 'h' + i, check_id: i % 2 ? 'LNX-SSH-001' : 'LNX-PERM-001', severity: 'critical' }));
  const c = ctx({ hosts: many.map((f) => host(f.asset_id)), configFindings: many, configAt: new Map(many.map((f) => [f.asset_id, at(1)])), portAt: new Map(many.map((f) => [f.asset_id, at(1)])), softwareAt: new Map(many.map((f) => [f.asset_id, at(1)])),
    agents: new Map(many.map((f) => [f.asset_id, { asset_id: f.asset_id, has_tls: 1, tls_enabled: 1, has_collectors: 1, collectors: ['logs'], reported_at: at(0.1).replace('T', ' ').slice(0, 23) }])) });
  const a = assembled(c); const last = a.findings[a.findings.length - 1]; assert.ok(a.findings.length >= 80);
  const d = deps(a, { saved: new Map([[AI.subjectOf(last.id), SAVED()]]) }); const { sent, post } = poster();
  const out = await S.handOver(post, { min_severity: 'high' }, NOW, d);
  assert.strictEqual(out.ready, 1); assert.strictEqual(sent[0].body.findings[0].id, last.id, 'the lowest-ranked finding with a suggestion is sent'); assert.strictEqual(d.calls.start.length, S.MAX_START);
});
