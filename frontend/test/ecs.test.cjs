'use strict';
// ECS pages (public/ecs.js, ecspage.js, the ECS block on the event page): grouping, the export request, and that everything is wired. Pure logic plus source checks.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const pub = (f) => fs.readFileSync(path.join(__dirname, '..', 'public', f), 'utf8');
const load = () => import('../public/ecs.js');

test('a record\'s ECS fields are grouped in reading order; absent values never appear', async () => {
  const X = await load();
  const g = X.groupFlat({ 'kavach.family': 'log', 'user.name': 'alice', 'host.name': 'h', '@timestamp': '2027-01-15T08:00:00Z', 'event.id': 'e1', 'event.category': ['authentication'], 'source.ip': '10.0.0.1', 'rule.id': '5710',
    'message': 'm', 'process.name': '', 'file.path': null, 'tags': [], 'threat.technique.id': ['T1110'], 'weird.thing': 1, 'kavach.synthetic': false });
  assert.deepStrictEqual(g.map((x) => x.ns), ['@timestamp', 'event', 'message', 'host', 'user', 'source', 'rule', 'threat', 'weird', 'kavach']);
  assert.deepStrictEqual(g.find((x) => x.ns === 'event').rows.map((r) => r.key), ['event.category', 'event.id']);
  assert.deepStrictEqual(g.find((x) => x.ns === 'kavach').rows.map((r) => [r.key, r.value]), [['kavach.family', 'log'], ['kavach.synthetic', false]], 'false is a value; empty text, null and [] are not');
  assert.deepStrictEqual(X.groupFlat(null), []); assert.strictEqual(X.namespaceOf('@timestamp'), '@timestamp'); assert.strictEqual(X.namespaceOf('threat.technique.id'), 'threat');
});

test('values are shown as text without losing false or lists', async () => {
  const X = await load();
  assert.deepStrictEqual([X.valueText(['a', 'b']), X.valueText(false), X.valueText(true), X.valueText(0), X.valueText('x')], ['a, b', 'false', 'true', '0', 'x']);
});

test('the export request only carries known values and respects the limits', async () => {
  const X = await load();
  assert.deepStrictEqual(X.exportQuery({}), { index: 'events', range: '1h', limit: 1000 });
  assert.deepStrictEqual(X.exportQuery({ index: 'alerts', range: '7d', limit: '250', asset: ' a-1 ', rule: '5710', family: 'fim' }), { index: 'alerts', range: '7d', limit: 250, asset: 'a-1', rule: '5710' }, 'family only applies to events');
  assert.deepStrictEqual(X.exportQuery({ index: 'events', family: 'k8s.audit' }).family, 'k8s.audit');
  const bad = X.exportQuery({ index: 'constructor', range: '999d', limit: '99999999', family: "x'; DROP", asset: '   ' });
  assert.deepStrictEqual(bad, { index: 'events', range: '1h', limit: 10000 }, 'unknown index and range, an injected family and a blank asset are dropped; the limit is capped');
  assert.strictEqual(X.exportQuery({ limit: '0' }).limit, 1); assert.strictEqual(X.exportQuery({ limit: 'abc' }).limit, 1000); assert.strictEqual(X.exportQuery({ asset: 'x'.repeat(500) }).asset.length, 200);
});

test('an API from before the ECS pages is recognised; labels and the ECS definition link', async () => {
  const X = await load();
  assert.ok(X.isOldSchema(undefined)); assert.ok(X.isOldSchema({})); assert.ok(X.isOldSchema({ views: { events: {} } })); assert.ok(!X.isOldSchema({ views: { events: { fields: [] } } }));
  assert.strictEqual(X.typeLabel({ type: 'keyword', array: true }), 'keyword (list)'); assert.strictEqual(X.typeLabel({ type: 'long', array: false }), 'long');
  assert.deepStrictEqual(X.sourceLines({ sources: [{ how: 'a' }, { how: 'b' }] }), ['a', 'b']); assert.deepStrictEqual(X.sourceLines({}), []);
  assert.strictEqual(X.sourceLink({ source: 'https://raw.githubusercontent.com/elastic/ecs/v8.17.0/generated/ecs/ecs_flat.yml' }), 'https://github.com/elastic/ecs/blob/v8.17.0/generated/ecs/ecs_flat.yml');
  assert.strictEqual(X.sourceLink({ source: 'https://evil.example/x' }), '', 'only the official repository is linked'); assert.strictEqual(X.sourceLink(null), '');
});

test('the pages are wired: navigation, route, the event page block (which never blocks the page), and text-only rendering', () => {
  const app = pub('app.js'); const page = pub('ecspage.js');
  assert.match(app, /\['ecs', 'ECS Mapping'\]/); assert.match(app, /ecs: \(f\) => ecsPage\(f, ECS_UI\)/); assert.match(app, /import \{ ecsPage, eventBlock as ecsEventBlock \} from '\.\/ecspage\.js'/);
  assert.match(app, /try \{ ecs = await api\('\/ecs\/event' \+ qs\(\{ index, id \}\)\); \} catch \(e\) \{ ecsError = /, 'the ECS request has its own catch');
  assert.match(app, /block\('ECS view \(Elastic Common Schema\)', ecsEventBlock\(d\.ecs, d\.ecsError, index, id\)\)/);
  assert.ok(!/innerHTML/.test(page), 'record and mapping text only ever becomes text nodes');
  assert.match(page, /download: '1'/, 'the single-record download goes through the audited server route'); assert.match(page, /X-Export-Truncated/, 'a cut export says so');
});
