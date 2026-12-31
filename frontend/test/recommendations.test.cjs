'use strict';
// Recommendations page logic (public/recommendations.js).
const test = require('node:test');
const assert = require('node:assert');
const path = require('path');
const load = () => import(path.join(__dirname, '..', 'public', 'recommendations.js'));
const item = (id, o = {}) => ({ id, severity: 'high', kind: 'confirmed', category: 'detection', confidence: 'medium', status: 'new', new_evidence: [], last_ts: '2026-11-25T10:00:00Z', hosts: [{ id: 'a1', name: 'web' }], potential: [], counts: { known_hosts: 1, potential_hosts: 0, known_users: 0, known_services: 0, known_assets: 0 }, ...o });

test('filters come from the address; unknown values mean "no filter"', async () => {
  const R = await load(); const c = R.filtersOf({ severity: 'urgent', range: '1y', sort: 'x', status: 'zzz', blast: '9' });
  assert.deepStrictEqual([c.severity, c.range, c.sort, c.status, c.blast], ['', '7d', 'priority', '', '']);
});
test('filters: severity, category, blast radius, affected asset (possible only on request), status', async () => {
  const R = await load(); const f = (o) => R.filtersOf(o);
  const items = [item('a'), item('b', { severity: 'low', category: 'vulnerability', counts: { known_hosts: 7, potential_hosts: 2, known_users: 0, known_services: 0, known_assets: 0 }, potential: [{ id: 'a9', name: 'db' }] }),
    item('c', { status: 'resolved' }), item('d', { status: 'resolved', new_evidence: ['newer'] }), item('e', { hosts: [], counts: { known_hosts: 0, potential_hosts: 0, known_users: 0, known_services: 0, known_assets: 0 } })];
  const ids = (o) => R.apply(items, f(o)).map((i) => i.id).sort().join('');
  assert.strictEqual(ids({}), 'abde', 'open includes a resolved item with new evidence, not a quiet one');
  assert.strictEqual(ids({ status: 'all' }), 'abcde'); assert.strictEqual(ids({ status: 'resolved' }), 'cd'); assert.strictEqual(ids({ severity: 'low' }), 'b'); assert.strictEqual(ids({ category: 'vulnerability' }), 'b');
  assert.strictEqual(ids({ blast: '6+' }), 'b'); assert.strictEqual(ids({ blast: 'unknown' }), 'e'); assert.strictEqual(ids({ blast: 'spread' }), 'b'); assert.strictEqual(ids({ asset: 'a9' }), ''); assert.strictEqual(ids({ asset: 'a9', pot: '1' }), 'b');
  assert.deepStrictEqual(R.assetOptions(items, false), [['a1', 'web']]); assert.deepStrictEqual(R.assetOptions(items, true), [['a9', 'db'], ['a1', 'web']]);
});
test('priority: severity, then activity before weaknesses, unconfirmed last; blast sort by known hosts', async () => {
  const R = await load();
  const items = [item('vuln', { severity: 'critical', category: 'vulnerability', counts: { known_hosts: 6, potential_hosts: 0, known_users: 0, known_services: 0, known_assets: 0 } }), item('inc', { severity: 'critical', category: 'incident' }), item('beh', { severity: 'critical', category: 'behavior', kind: 'unconfirmed' }), item('low', { severity: 'low', category: 'incident' })];
  assert.deepStrictEqual(R.apply(items, R.filtersOf({})).map((i) => i.id), ['inc', 'vuln', 'beh', 'low']);
  assert.strictEqual(R.apply(items, R.filtersOf({ sort: 'blast' }))[0].id, 'vuln');
});
test('blast text never adds possible hosts to known ones', async () => {
  const R = await load();
  assert.deepStrictEqual(R.blastText({ known_hosts: 1, potential_hosts: 2, known_users: 1, known_services: 0, known_assets: 0 }), { known: '1 host, 1 account', potential: '2 more hosts possibly connected' });
  assert.match(R.blastText({ known_hosts: 0, potential_hosts: 0, known_users: 0, known_services: 0, known_assets: 3 }).known, /Number of hosts unknown, 3 other assets/);
});
test('an empty list is explained, and missing data is never "all clear"', async () => {
  const R = await load(); const c = R.filtersOf({});
  assert.match(R.emptyState(0, 0, [{ key: 'alerts', label: 'Alerts', state: 'unavailable' }], c).hint, /not a clean result/);
  assert.match(R.emptyState(0, 0, [{ key: 'events', state: 'empty' }, { key: 'alerts', state: 'empty' }], c).title, /Not enough data/);
  assert.match(R.emptyState(0, 0, [], c).hint, /does not show that the environment is secure/);
  assert.match(R.emptyState(4, 0, [], R.filtersOf({ severity: 'low' })).hint, /4 recommendations are hidden/);
  assert.strictEqual(R.emptyState(4, 2, [], c), null);
});
test('review rules: note, tick, reason and the typed target; links stay inside the console', async () => {
  const R = await load();
  assert.ok(R.statusProblem('resolved', 'ok', true)); assert.ok(R.statusProblem('in_progress', '', false)); assert.strictEqual(R.statusProblem('in_progress', '', true), '');
  assert.ok(R.requestProblem('1.2.3.4', 'short', '1.2.3.4')); assert.ok(R.requestProblem('1.2.3.4', 'a long enough reason', '1.2.3')); assert.strictEqual(R.requestProblem('1.2.3.4', 'a long enough reason', '1.2.3.4'), '');
  assert.deepStrictEqual(R.transitions('new').map((t) => t[0]), ['in_progress', 'resolved', 'dismissed']);
  for (const bad of ['javascript:alert(1)', 'https://evil.example', '//evil', '#/a b', null]) assert.strictEqual(R.safeLink(bad), '#/recommendations');
  assert.strictEqual(R.safeLink('#/event?index=alerts&id=al-1'), '#/event?index=alerts&id=al-1');
});
