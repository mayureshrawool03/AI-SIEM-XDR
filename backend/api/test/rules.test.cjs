'use strict';
// Detection rules in the API: change history and audit, activation rules, an unreachable engine, and the pure list / export logic. No database, no network.
const test = require('node:test');
const assert = require('node:assert');
const path = require('path');
const SRC = path.join(__dirname, '..', 'src');
process.env.MITRE_MAP = path.join(__dirname, '..', '..', 'ruleset', 'mitre_map.json');
process.env.WAZUH_RULESET_DIR = path.join(__dirname, '..', '..', 'ruleset', 'wazuh-4.14');

const ch = require(path.join(SRC, 'ch'));
const audit = require(path.join(SRC, 'audit'));
const R = require(path.join(SRC, 'rulemgmt'));
const rec = require(path.join(SRC, 'routes', 'recommendations'));

// a tiny stand-in for the two tables the routes read and write
const table = []; const audits = [];
ch.insert = async (t, rows) => { if (t === 'detection_rules') table.push(...rows.map((r) => ({ ...r }))); };
ch.query = async (sql, p = {}) => {
  if (sql.includes('LIMIT 1 BY rule_uid')) { const m = new Map(); for (const r of table.slice().sort((a, b) => b.revision - a.revision)) if (!m.has(r.rule_uid)) m.set(r.rule_uid, r); return [...m.values()]; }
  if (sql.includes('SELECT content, compat')) return table.filter((r) => r.rule_uid === p.u && r.version === p.v && r.content).sort((a, b) => b.revision - a.revision).slice(0, 1);
  return [];
};
audit.log = (req, action, resource, detail, outcome) => audits.push({ user: req.user.name, action, resource, detail: String(detail || ''), outcome });
let engineUp = true;
rec.postJson = async (url, headers, body) => {
  if (!engineUp) { const e = new Error('connect ECONNREFUSED'); e.code = 'ECONNREFUSED'; throw e; }
  const q = JSON.parse(body);
  if (q.op === 'validate' && q.kind === 'custom') { const d = JSON.parse(q.content); return { status: 200, json: d.bad ? { kind: 'custom', ok: false, errors: ['severity is required'], warnings: [] } : { kind: 'custom', ok: true, status: 'supported', errors: [], warnings: [], document: q.content, name: d.name, level: d.severity, groups: [], mitre: [] } }; }
  return { status: 200, json: {} };
};
const routes = {};
require(path.join(SRC, 'routes', 'rules'))({ get: (p, f) => { routes['GET ' + p] = f; }, post: (p, f) => { routes['POST ' + p] = f; } }, (perm, fn) => [Object.assign(fn, { perm })]);
const call = (route, body = {}, params = {}) => routes[route]({ body, params, query: {}, user: { name: 'alice', role: 'admin' } }, {});
const doc = (name, severity = 9) => JSON.stringify({ name, severity });

test('only administrators may change, validate, preview or export rules', () => {
  for (const [k, f] of Object.entries(routes)) {
    const open = ['GET /rules', 'GET /rules/:uid', 'GET /rules/fields', 'GET /rules/changes'].includes(k) ? 'read' : ['POST /rules/ai', 'GET /rules/ai/status'].includes(k) ? 'ai' : 'admin';
    assert.strictEqual(f.perm, open, k);
  }
});

test('create, edit, enable, disable and delete each append who did what; nothing is active until enabled', async () => {
  table.length = 0; audits.length = 0;
  const made = await call('POST /rules', { kind: 'custom', content: doc('one') });
  assert.strictEqual(made.status, 'draft'); assert.strictEqual(table[0].active_version, 0);
  const uid = made.uid; const at = { uid };
  assert.strictEqual((await call('POST /rules/:uid/enable', { expected_revision: 1 }, at)).__status, 400, 'confirm is required');
  assert.strictEqual((await call('POST /rules/:uid/enable', { expected_revision: 7, confirm: true }, at)).code, 'stale');
  assert.strictEqual((await call('POST /rules/:uid/enable', { confirm: true }, at)).__status, 400, 'a revision is required');
  assert.strictEqual((await call('POST /rules/:uid/enable', { expected_revision: 1, confirm: true }, at)).active_version, 1);
  const edit = await call('POST /rules/:uid/update', { expected_revision: 2, content: doc('two', 12) }, at);
  assert.strictEqual(edit.pending_changes, true);
  assert.deepStrictEqual([table.at(-1).status, table.at(-1).version, table.at(-1).active_version], ['enabled', 2, 1], 'the running version stays until it is activated');
  assert.strictEqual((await call('POST /rules/:uid/delete', { expected_revision: 3, confirm: true }, at)).__status, 409, 'an enabled rule cannot be deleted');
  await call('POST /rules/:uid/disable', { expected_revision: 3, confirm: true }, at);
  await call('POST /rules/:uid/delete', { expected_revision: 4, confirm: true }, at);
  assert.deepStrictEqual(table.map((r) => [r.revision, r.action, r.actor, r.actor_role]), [[1, 'create', 'alice', 'admin'], [2, 'enable', 'alice', 'admin'], [3, 'edit', 'alice', 'admin'], [4, 'disable', 'alice', 'admin'], [5, 'delete', 'alice', 'admin']]);
  assert.ok(table.every((r) => r.content), 'every row keeps the content of its version');
  assert.deepStrictEqual(audits.map((a) => a.action), ['rules.create', 'rules.enable', 'rules.edit', 'rules.disable', 'rules.delete']);
  assert.ok(!audits.some((a) => /severity|"name"/.test(a.detail)), 'rule content is not written to the audit log');
});

test('two simultaneous changes to the same revision: one wins, the other is told it is stale', async () => {
  table.length = 0;
  const { uid } = await call('POST /rules', { kind: 'custom', content: doc('race') });
  const both = await Promise.all([call('POST /rules/:uid/enable', { expected_revision: 1, confirm: true }, { uid }), call('POST /rules/:uid/update', { expected_revision: 1, content: doc('other') }, { uid })]);
  assert.strictEqual(both.filter((r) => r.ok).length, 1); assert.strictEqual(both.filter((r) => r.code === 'stale').length, 1);
});

test('an invalid rule is not saved; with the engine down nothing is created or enabled but disabling still works', async () => {
  table.length = 0; engineUp = true;
  assert.strictEqual((await call('POST /rules', { kind: 'custom', content: JSON.stringify({ bad: true }) })).__status, 400);
  const { uid } = await call('POST /rules', { kind: 'custom', content: doc('kept') });
  await call('POST /rules/:uid/enable', { expected_revision: 1, confirm: true }, { uid });
  engineUp = false;
  assert.strictEqual((await call('POST /rules', { kind: 'custom', content: doc('no') })).code, 'engine_unavailable');
  assert.strictEqual((await call('POST /rules/:uid/update', { expected_revision: 2, content: doc('changed') }, { uid })).code, 'engine_unavailable');
  assert.strictEqual((await call('POST /rules/:uid/disable', { expected_revision: 2, confirm: true }, { uid })).ok, true);
  assert.strictEqual((await call('POST /rules/:uid/enable', { expected_revision: 3, confirm: true }, { uid })).code, 'engine_unavailable');
  assert.strictEqual(table.at(-1).status, 'disabled');
  engineUp = true;
});

test('switching a built-in off needs the consequences acknowledged and a reason', async () => {
  table.length = 0;
  const at = { uid: 'builtin:5700' };
  const first = await call('POST /rules/:uid/disable', { expected_revision: 0, confirm: true }, at);
  assert.strictEqual(first.code, 'acknowledge_dependents'); assert.ok(first.descendants > 5);
  assert.strictEqual((await call('POST /rules/:uid/disable', { expected_revision: 0, confirm: true, acknowledge_dependents: true, note: 'x' }, at)).__status, 400);
  assert.strictEqual((await call('POST /rules/:uid/disable', { expected_revision: 0, confirm: true, acknowledge_dependents: true, note: 'replaced by a local rule' }, at)).ok, true);
  assert.deepStrictEqual([table[0].kind, table[0].rule_id, table[0].status], ['vendored', 'wazuh-5700', 'disabled']);
  assert.strictEqual((await call('POST /rules/:uid/enable', { expected_revision: 1, confirm: true }, at)).ok, true);
});

test('a missing migration is said plainly', async () => {
  const real = ch.query; ch.query = async () => { throw new Error('clickhouse: Code: 60. DB::Exception: UNKNOWN_TABLE siem.detection_rules'); };
  const out = await call('POST /rules', { kind: 'custom', content: doc('x') }); ch.query = real;
  assert.strictEqual(out.__status, 503); assert.match(out.error, /migration 026/);
});

test('what is running comes from the processor report, and an old report proves nothing', () => {
  const now = Date.parse('2026-11-26T10:00:00Z');
  const rep = (ts, rules) => [{ instance: 'p', ts, report: JSON.stringify({ rules, disabled_builtin: [], wazuh_rules_on: true }) }];
  const head = { rule_uid: 'custom:aaaaaaaa', kind: 'custom', status: 'enabled', active_version: 2 };
  assert.strictEqual(R.running(head, R.engineState(rep('2026-11-26 09:59:30.000', { 'custom:aaaaaaaa': { v: 2, ok: true } }), now)).state, 'running');
  assert.strictEqual(R.running(head, R.engineState(rep('2026-11-26 09:59:30.000', { 'custom:aaaaaaaa': { v: 1, ok: true } }), now)).state, 'pending');
  assert.strictEqual(R.running(head, R.engineState(rep('2026-11-26 09:59:30.000', { 'custom:aaaaaaaa': { v: 2, ok: false, error: 'parent missing' } }), now)).note, 'parent missing');
  assert.strictEqual(R.engineState(rep('2026-11-26 09:00:00.000', {}), now).state, 'stale'); assert.strictEqual(R.engineState([], now).state, 'none');
  assert.strictEqual(R.running(head, R.engineState([], now)).state, 'unknown');
});

test('list filters by source, status, severity, group, compatibility and ATT&CK', () => {
  const builtin = [{ id: '5716', level: 5, description: 'sshd failed', groups: ['sshd'], mitre: ['T1110.001'], parent: '5700' }, { id: '9', level: 12, description: 'x', groups: [], mitre: [], parent: '5716' }];
  const heads = [{ rule_uid: 'wazuh:100001', rule_id: 'wazuh-100001', kind: 'wazuh', status: 'draft', active_version: 0, version: 1, level: 12, name: 'mine', groups: ['local'], mitre: [], compat: '{"status":"partial"}', folder: 'ssh' }];
  const rows = R.buildList({ builtin, heads, compatOf: (id) => ({ status: id === '9' ? 'unsupported' : 'supported', loaded: id !== '9' }), engine: { state: 'none' }, fired: { 'wazuh-5716': 3 } });
  const ids = (q) => R.filterList(rows, q).map((r) => r.id).sort();
  assert.deepStrictEqual(ids({ source: 'wazuh' }), ['100001']); assert.deepStrictEqual(ids({ status: 'not_loaded' }), ['9']); assert.deepStrictEqual(ids({ severity: 'high' }), ['100001', '9']);
  assert.deepStrictEqual(ids({ group: 'sshd' }), ['5716']); assert.deepStrictEqual(ids({ compat: 'partial' }), ['100001']); assert.deepStrictEqual(ids({ mitre: 'T1110' }), ['5716']); assert.deepStrictEqual(ids({ q: 'ssh' }), ['100001', '5716']);
  assert.deepStrictEqual(ids({ severity: 'constructor' }), []);
  assert.deepStrictEqual(R.builtinDescendants(builtin, '5700').sort(), ['5716', '9']);
});

test('exports hold rule content only, and a custom bundle reads back', () => {
  const out = R.exportCustom([{ uid: 'custom:aaaaaaaa', folder: 'f', content: doc('n'), actor: 'alice', note: 'secret note' }]);
  assert.ok(!out.includes('alice') && !out.includes('secret note'));
  const back = R.readCustomBundle(out); assert.strictEqual(back.items[0].uid, 'custom:aaaaaaaa'); assert.strictEqual(JSON.parse(back.items[0].content).name, 'n');
  assert.ok(R.readCustomBundle('{"format":"other"}').error); assert.ok(R.readCustomBundle('<xml>').error);
  assert.ok(!R.exportWazuh([{ content: '<group name="a,"/>', actor: 'alice' }]).includes('alice'));
});

test('the Linux EDR rule pack is a file the importer accepts: stable ids, nothing marked active', () => {
  const text = require('fs').readFileSync(require('path').join(__dirname, '..', '..', 'rulepacks', 'kavach-edr-linux.json'), 'utf8');
  const back = R.readCustomBundle(text);
  assert.ok(!back.error, back.error);
  assert.ok(back.items.length >= 25 && back.items.every((x) => /^custom:[0-9a-f]{8}$/.test(x.uid) && x.folder === 'EDR pack (Linux)'));
  assert.strictEqual(new Set(back.items.map((x) => x.uid)).size, back.items.length, 'ids are unique, so a second import skips instead of duplicating');
  for (const x of back.items) { const r = JSON.parse(x.content); assert.ok(r.mitre.length && r.groups.includes('kavach-edr-pack')); assert.ok(!('status' in r) && !('enabled' in r) && !('active' in r), 'the file cannot carry an active state'); }
});
