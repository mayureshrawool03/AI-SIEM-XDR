'use strict';
const test = require('node:test');
const assert = require('node:assert');

test('the guided form and the rule document say the same thing', async () => {
  const M = await import('../public/rules.js');
  const doc = { format: M.CUSTOM_FORMAT, name: 'n', description: 'd', severity: 9, families: ['log'], match: { all: [{ field: 'user', op: 'in', value: ['a', 'b'] }, { field: 'src_ip', op: 'exists' }] },
    exclude: [[{ field: 'user', op: 'equals', value: 'x, y' }]], threshold: { count: 3, window_s: 60, group_by: ['user'] }, mitre: ['T1110'], groups: ['g'], recommendation: 'r' };
  const { form } = M.fromDocument(JSON.stringify(doc));
  assert.deepStrictEqual(M.toDocument(form), doc);
});

test('severity is never filled in for the person, and the form refuses to drop what it cannot show', async () => {
  const M = await import('../public/rules.js');
  assert.ok(!('severity' in M.toDocument({ ...M.blankForm(), name: 'n' })));
  assert.match(M.fromDocument('{"name":"n","extra":1}').error, /without losing/);
  assert.match(M.fromDocument('{"match":{"all":[{"field":"a","op":"in","value":["x,y"]}]}}').error, /without losing/);
  assert.match(M.fromDocument('nope').error, /not valid JSON/);
});

test('service states, upload checks and field list', async () => {
  const M = await import('../public/rules.js');
  assert.strictEqual(M.enginebanner({ state: 'ok', wazuh_rules_on: true }, '', ''), null);
  assert.strictEqual(M.enginebanner({ state: 'stale', note: 's' }, '', '').tone, 'stale'); assert.strictEqual(M.enginebanner({ state: 'ok' }, 'down', '').tone, 'unavailable'); assert.strictEqual(M.enginebanner({}, 'x', 'migration').tone, 'setup');
  assert.match(M.fileProblem({ name: 'a.exe', size: 1 }), /Only .xml/); assert.match(M.fileProblem({ name: 'a.xml', size: M.MAX_FILE + 1 }), /larger/); assert.strictEqual(M.fileProblem({ name: 'a.json', size: 3 }), '');
  const opts = M.fieldOptions({ common: [{ name: 'user', help: 'u' }], data: { fim: ['data.path'] }, discovered: [{ field: 'data.path', families: ['fim'], seen: 2 }, { field: 'data.verb', families: ['k8s.audit'], seen: 1 }] }, ['fim']);
  assert.deepStrictEqual(opts.map((o) => o.value), ['user', 'data.path']);
  assert.match(M.importSummary({ tally: { create: 2, rejected: 1 }, rules: [{ status: 'unsupported' }] }), /2 new.*1 rejected.*cannot|2 new.*1 rejected.*not enabled/);
});

test('an API from before the Rules pages is recognised', async () => {
  const M = await import('../public/rules.js');
  assert.ok(M.isOldList({ rows: [], total: 0, kpis: {}, groups: [], levels: [] }), 'the old list answer');
  assert.ok(!M.isOldList({ rows: [], engine: { state: 'ok' }, techniques: [], groups: [] }));
  assert.ok(M.isOldDetail({ rule: { id: '5716' }, children: [] }), 'the old detail answer');
  assert.ok(!M.isOldDetail({ rule: { uid: 'builtin:5716' }, engine: {} }));
});
