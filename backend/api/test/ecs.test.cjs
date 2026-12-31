'use strict';
// ECS view in the API (docs/ecs.md): nesting of the views' flat rows, the description of the mapping, and the read-only routes (event, export, schema). No database, no network.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const SRC = path.join(__dirname, '..', 'src');
const ch = require(path.join(SRC, 'ch'));
const audit = require(path.join(SRC, 'audit'));
const E = require(path.join(SRC, 'ecs'));

const sqls = []; let rows = []; let fail = null; let tables = ['events_ecs', 'alerts_ecs']; const audits = [];
ch.query = async (sql, p = {}) => {
  sqls.push({ sql, p });
  if (fail) throw new Error(fail);
  if (sql.includes('FROM system.tables')) return tables.map((name) => ({ name }));
  return rows;
};
audit.log = (req, action, resource, detail) => audits.push({ user: req.user.name, action, resource, detail: String(detail || '') });
const routes = {}; const mk = (perm, fn) => [Object.assign(fn, { perm })];
require(path.join(SRC, 'routes', 'ecs'))({ get: (p, f) => { routes['GET ' + p] = f; } }, mk);
const mkres = () => { const headers = {}; return { headers, setHeader: (k, v) => { headers[k] = v; } }; };
const call = (route, query = {}, role = 'analyst', res = mkres()) => routes[route]({ query, user: { name: 'alice', role } }, res);
const reset = () => { sqls.length = 0; rows = []; fail = null; tables = ['events_ecs', 'alerts_ecs']; audits.length = 0; delete process.env.ECS_SCHEMA_DIR; E.resetCache(); };

// ------------------------------------------------------------------ nest
test('nest: dotted ECS names become objects; absent values are omitted; dates become ISO 8601', () => {
  const flat = { '@timestamp': '2027-01-15 08:00:00.123', 'event.ingested': '2027-01-15 08:00:01.000', 'event.id': 'e1', 'event.category': ['authentication'], 'event.type': [], 'host.name': 'h', 'user.name': null, 'message': '',
    'source.port': 22, 'kavach.synthetic': false, 'threat.technique.id': ['T1110'], 'threat.technique.subtechnique.id': ['T1110.001'] };
  const d = E.nest(flat, new Set(['@timestamp', 'event.ingested']));
  assert.deepStrictEqual(d, { '@timestamp': '2027-01-15T08:00:00.123Z', event: { ingested: '2027-01-15T08:00:01.000Z', id: 'e1', category: ['authentication'] }, host: { name: 'h' }, source: { port: 22 }, kavach: { synthetic: false },
    threat: { technique: { id: ['T1110'], subtechnique: { id: ['T1110.001'] } } } });
  assert.ok(!('user' in d) && !('message' in d) && !('type' in d.event), 'null, empty text and empty arrays are omitted; false and 0 are kept');
  assert.strictEqual(E.nest({ 'a.b': 0 }).a.b, 0);
});

test('nest: only fields declared as dates are reformatted; other text that looks like a time is left alone', () => {
  assert.strictEqual(E.nest({ message: '2027-01-15 08:00:00', '@timestamp': '2027-01-15 08:00:00' }, new Set(['@timestamp']))['@timestamp'], '2027-01-15T08:00:00Z');
  assert.strictEqual(E.nest({ message: '2027-01-15 08:00:00' }, new Set(['@timestamp'])).message, '2027-01-15 08:00:00');
  assert.strictEqual(E.isoTime('2027-01-15T08:00:00.5'), '2027-01-15T08:00:00.5Z'); assert.strictEqual(E.isoTime('yesterday'), 'yesterday');
});

test('nest: a name that clashes with another is kept under _conflicts (nothing is lost), and hostile names cannot pollute anything', () => {
  const d = E.nest({ 'x.y': 1, 'x': 2, 'a': 'leaf', 'a.b': 'child', 'ok.v': 3 });
  assert.deepStrictEqual(d.x, { y: 1 }, 'the first value keeps its place'); assert.strictEqual(d.a, 'leaf'); assert.deepStrictEqual(d._conflicts, { x: 2, 'a.b': 'child' }); assert.deepStrictEqual(d.ok, { v: 3 });
  const evil = E.nest({ '__proto__.polluted': 'yes', 'constructor.prototype.p': 'yes', 'a..b': 1, 'ok.v': 2 });
  assert.strictEqual({}.polluted, undefined); assert.strictEqual(Object.prototype.p, undefined); assert.deepStrictEqual(evil, { ok: { v: 2 } });
  assert.deepStrictEqual(E.nest(null), {}); assert.deepStrictEqual(E.flatten({ a: 1, b: null, c: [], d: '', e: false }), { a: 1, e: false });
  assert.ok(!E.nest({ a: 1 })._conflicts, 'no conflict key on a normal document');
});

// ------------------------------------------------------------------ the description comes from the spec
test('the mapping is described from the spec: every ECS field, where it comes from, the classification and what is not mapped', () => {
  reset();
  const s = E.loadSchema(); assert.ok(s, 'the spec is found in the source tree');
  const d = E.describe(s.spec, s.subset);
  assert.strictEqual(d.ecs_version, '8.17.0'); assert.match(d.source, /elastic\/ecs\/v8\.17\.0/); assert.match(d.source_sha256, /^[0-9a-f]{64}$/);
  const names = (v) => d.views[v].fields.map((f) => f.ecs);
  assert.deepStrictEqual(names('events'), [...new Set(s.spec.fields.events.map((f) => f.ecs))]); assert.deepStrictEqual(names('alerts'), [...new Set(s.spec.fields.alerts.map((f) => f.ecs))]);
  const f = (n) => d.views.events.fields.find((x) => x.ecs === n);
  assert.deepStrictEqual([f('threat.technique.id').array, f('host.name').array, f('event.severity').type, f('@timestamp').type], [true, false, 'long', 'date']);
  assert.match(f('file.hash.sha256').sources[0].how, /data\.new\.sha256 or data\.old\.sha256 \(fim events\)/);
  assert.match(f('source.ip').sources[0].how, /only when it is a valid IP address/); assert.match(f('log.file.path').sources[0].how, /only when it starts with \//);
  assert.match(f('file.name').sources[0].how, /last part of the file path/, 'a derived field is explained by the spec text');
  assert.strictEqual(f('event.action').sources.length, s.spec.fields.events.filter((e) => e.ecs === 'event.action').length, 'every entry for a field is described');
  assert.ok(f('event.action').sources.length >= 4 && f('event.action').sources.some((x) => x.families.includes('process')) && f('kavach.family').level === 'custom');
  assert.ok(d.views.events.classify.some((c) => /family fim and data\.change = created/.test(c.when) && c.category[0] === 'file' && c.type[0] === 'creation'));
  assert.ok(d.views.events.unmapped.some((u) => u.name === 'decoder' && u.why) && d.views.alerts.unmapped.some((u) => u.name === 'context'));
  assert.deepStrictEqual(d.views.events.view, 'events_ecs');
});

// ------------------------------------------------------------------ routes
test('the ECS routes are read-only and open to anyone who can read', () => {
  for (const k of ['GET /ecs/schema', 'GET /ecs/event', 'GET /ecs/export']) assert.strictEqual(routes[k].perm, 'read', k);
  assert.deepStrictEqual(Object.keys(routes).sort(), ['GET /ecs/event', 'GET /ecs/export', 'GET /ecs/schema']);
});

test('schema: says whether the views exist; without the mapping files it says so instead of failing', async () => {
  reset();
  let s = await call('GET /ecs/schema'); assert.deepStrictEqual([s.applied.events, s.applied.alerts, s.setup], [true, true, '']); assert.ok(s.views.events.fields.length > 40);
  tables = ['events_ecs']; s = await call('GET /ecs/schema'); assert.deepStrictEqual([s.applied.alerts, /migration 031/.test(s.setup)], [false, true]);
  fail = 'clickhouse: Code: 159 timeout'; s = await call('GET /ecs/schema'); assert.match(s.setup, /could not be checked/); assert.ok(s.views, 'the description still comes back');
  reset(); process.env.ECS_SCHEMA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'ecs-empty-'));
  s = await call('GET /ecs/schema'); assert.deepStrictEqual([s.__status, s.code], [503, 'schema_missing']); reset();
});

test('event: id and index are validated; the id is bound, never concatenated; event.original needs raw_logs', async () => {
  reset();
  assert.strictEqual((await call('GET /ecs/event', { index: 'syslogs', id: 'x' })).__status, 400); assert.strictEqual((await call('GET /ecs/event', { index: 'events' })).code, 'bad_id');
  assert.strictEqual((await call('GET /ecs/event', { index: 'events', id: 'nope' })).code, 'not_found');
  rows = [{ '@timestamp': '2027-01-15 08:00:00.000', 'event.id': 'e1', 'host.name': 'h', 'event.category': ['file'], 'event.severity': null, 'source.port': 22, 'kavach.synthetic': false }];
  const id = "e1' OR 1=1 --";
  const viewer = await call('GET /ecs/event', { index: 'events', id }, 'viewer');
  const q = sqls.at(-1); assert.ok(!q.sql.includes('OR 1=1') && q.p.id === id && /FROM siem\.events_ecs WHERE `event\.id` = \{id:String\}/.test(q.sql), 'bound');
  assert.match(q.sql, /EXCEPT \(`event\.original`\)/); assert.strictEqual(viewer.original_included, false); assert.match(viewer.note, /raw logs/);
  assert.deepStrictEqual(viewer.ecs, { '@timestamp': '2027-01-15T08:00:00.000Z', event: { id: 'e1', category: ['file'] }, host: { name: 'h' }, source: { port: 22 }, kavach: { synthetic: false } });
  assert.deepStrictEqual(Object.keys(viewer.flat).sort(), ['@timestamp', 'event.category', 'event.id', 'host.name', 'kavach.synthetic', 'source.port'], 'flat has no empty values');
  assert.strictEqual(viewer.flat['@timestamp'], '2027-01-15T08:00:00.000Z', 'the flat list shows UTC explicitly, like the nested document');
  await call('GET /ecs/event', { index: 'alerts', id: 'a1' }, 'analyst'); const a = sqls.at(-1).sql;
  assert.ok(!/EXCEPT/.test(a) && /FROM siem\.alerts_ecs/.test(a), 'an analyst may read raw logs, so the original is kept'); assert.strictEqual((await call('GET /ecs/event', { index: 'alerts', id: 'a1' }, 'analyst')).original_included, true);
});

test('export: bounded in time and size, filters bound, NDJSON of nested documents, audited without content', async () => {
  reset();
  const long = await call('GET /ecs/export', { index: 'events', from: '2027-01-01T00:00:00Z', to: '2027-01-20T00:00:00Z' }); assert.deepStrictEqual([long.__status, long.code], [400, 'range_too_long']);
  assert.strictEqual((await call('GET /ecs/export', { index: 'nope' })).__status, 400);
  rows = [{ '@timestamp': '2027-01-15 08:00:00.000', 'event.id': 'e1', 'host.name': 'h' }, { '@timestamp': '2027-01-15 07:00:00.000', 'event.id': 'e2', 'rule.id': '5710' }];
  const res = mkres(); const out = await call('GET /ecs/export', { index: 'events', range: '6h', asset: "a1' OR '1'='1", rule: '5710', family: 'fim', limit: '999999' }, 'viewer', res);
  const q = sqls.at(-1); assert.match(q.sql, /LIMIT 10001$/); assert.match(q.sql, /EXCEPT \(`event\.original`\)/); assert.ok(!q.sql.includes("OR '1'='1"));
  assert.deepStrictEqual([q.p.asset, q.p.rule, q.p.family], ["a1' OR '1'='1", '5710', 'fim']); assert.match(q.sql, /ORDER BY `@timestamp` DESC, `event\.id` LIMIT 1 BY `event\.id`/);
  const lines = out.__file.body.trim().split('\n').map((l) => JSON.parse(l)); assert.strictEqual(lines.length, 2); assert.strictEqual(lines[0]['@timestamp'], '2027-01-15T08:00:00.000Z'); assert.deepStrictEqual(lines[0].host, { name: 'h' });
  assert.match(out.__file.name, /^kavach-ecs-events-\d{14}\.ndjson$/); assert.match(out.__file.type, /ndjson/);
  assert.deepStrictEqual([res.headers['X-Export-Rows'], res.headers['X-Export-Truncated']], ['2', 'false']);
  assert.strictEqual(audits.at(-1).action, 'export.ecs'); assert.match(audits.at(-1).detail, /2 record\(s\), event\.original omitted/); assert.ok(!/h|5710/.test(audits.at(-1).detail.replace(/record|omitted|original|event/g, '')), 'no record content in the audit entry');
  await call('GET /ecs/export', { index: 'alerts', family: 'fim' }, 'analyst'); assert.ok(!/kavach\.family/.test(sqls.at(-1).sql), 'alerts have no family'); assert.ok(!/EXCEPT/.test(sqls.at(-1).sql));
});

test('export: a result larger than the limit is cut and says so; an empty result is an empty file; a missing migration is said plainly', async () => {
  reset(); rows = Array.from({ length: 4 }, (_, i) => ({ 'event.id': 'e' + i, '@timestamp': '2027-01-15 08:00:00.000' }));
  const res = mkres(); const out = await call('GET /ecs/export', { index: 'events', limit: '3' }, 'analyst', res);
  assert.strictEqual(out.__file.body.trim().split('\n').length, 3); assert.deepStrictEqual([res.headers['X-Export-Rows'], res.headers['X-Export-Truncated']], ['3', 'true']); assert.match(audits.at(-1).detail, /cut at the limit/);
  rows = []; assert.strictEqual((await call('GET /ecs/export', { index: 'events' })).__file.body, '');
  fail = 'clickhouse: Code: 60. DB::Exception: UNKNOWN_TABLE siem.events_ecs'; const m = await call('GET /ecs/export', { index: 'events' }); assert.deepStrictEqual([m.__status, m.code], [503, 'migration_required']); assert.match(m.error, /migration 031/);
});

test('event download: one record as a file, audited, with the same redaction rule; the file name cannot carry path characters', async () => {
  reset(); rows = [{ '@timestamp': '2027-01-15 08:00:00.000', 'event.id': 'e1', 'host.name': 'h' }];
  const out = await call('GET /ecs/event', { index: 'events', id: '../../etc/passwd', download: '1' }, 'viewer');
  assert.match(out.__file.name, /^kavach-ecs-event-[A-Za-z0-9._-]+\.json$/); assert.ok(!out.__file.name.includes('/'));
  assert.deepStrictEqual(JSON.parse(out.__file.body), { '@timestamp': '2027-01-15T08:00:00.000Z', event: { id: 'e1' }, host: { name: 'h' } });
  assert.strictEqual(audits.at(-1).action, 'export.ecs'); assert.match(audits.at(-1).detail, /event\.original omitted/); assert.match(sqls.at(-1).sql, /EXCEPT \(`event\.original`\)/);
  const viewing = audits.length; await call('GET /ecs/event', { index: 'events', id: 'e1' }); assert.strictEqual(audits.length, viewing, 'viewing is not an export: only a download is audited');
});
