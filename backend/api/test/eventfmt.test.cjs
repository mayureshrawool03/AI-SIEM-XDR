'use strict';
// Readable event messages and the API that attaches them. Run: cd backend/api && npm test
const test = require('node:test');
const assert = require('node:assert');
const path = require('path');
const SRC = path.join(__dirname, '..', 'src');
const { formatEvent, readableDoc, attachReadable, helperSelect } = require(path.join(SRC, 'eventfmt'));
const f = (row, o) => formatEvent(row, o);

test('a readable stored message is used as it is', () => {
  const r = f({ family: 'log', message: 'Failed password for invalid user admin from 203.0.113.9 port 52211 ssh2', data: '{"decoded":{"srcip":"1.2.3.4"}}', user: 'someone' });
  assert.strictEqual(r.source, 'message');
  assert.strictEqual(r.text, 'Failed password for invalid user admin from 203.0.113.9 port 52211 ssh2');
  assert.deepStrictEqual(r.warnings, []);
});

test('processor sentences for other event types are kept', () => {
  for (const [family, message] of [['fim', 'modified /etc/passwd'], ['k8s.rbac', 'k8s rbac RoleBinding x -> admin'], ['inventory.software', 'software inventory snapshot: 519 packages'], ['container.runtime', 'container web exec (nginx:1.27)']]) {
    assert.deepStrictEqual([f({ family, message }).text, f({ family, message }).source], [message, 'message'], family);
  }
});

test('JSON log: its own message field is shown, including nested and prefixed records', () => {
  assert.strictEqual(f({ family: 'log', message: '{"level":"error","msg":"database connection refused","db":"orders"}' }).text, 'database connection refused');
  assert.strictEqual(f({ family: 'log', message: '{"event":{"Message":"user locked out"}}' }).text, 'user locked out');
  const p = f({ family: 'log', message: 'payments-api: {"message":"charge declined","code":402}' });
  assert.deepStrictEqual([p.text, p.source], ['payments-api: charge declined', 'structured']);
  assert.strictEqual(f({ family: 'log', message: '{"message":"{\\"msg\\":\\"inner text\\"}"}' }).text, 'inner text');
  assert.strictEqual(f({ family: 'log', message: '[{"msg":"first"},{"msg":"second"}]' }).text, 'first (+1 more records)');
});

test('JSON without a message field becomes a summary made only of present values', () => {
  const r = f({ family: 'log', hostname: 'web-01', message: '{"action":"login","username":"alice","src_ip":"198.51.100.4","src_port":4000,"dst_ip":"10.0.0.5","outcome":"failure","other":1}' });
  assert.strictEqual(r.source, 'composed');
  assert.strictEqual(r.text, 'Log record: login · user alice · 198.51.100.4:4000 → 10.0.0.5 · result failure · on web-01');
  const only = f({ family: 'log', message: '{"user":"bob"}' });
  assert.strictEqual(only.text, 'Log record: user bob');                       // no invented action, result, address or host
});

test('empty message: composed from columns and structured data (k8s audit, Windows, unknown family)', () => {
  const k = f({ family: 'k8s.audit', message: '', data: '{"verb":"create","resource":"pods","namespace":"prod","name":"api-1","user":"system:admin","source_ips":["10.1.1.1"],"response_code":201}' });
  assert.strictEqual(k.text, 'Kubernetes audit: create · pods prod/api-1 · user system:admin · from 10.1.1.1 · result 201');
  const w = f({ family: 'log', message: '', data: '{"decoded":{},"windows":{"channel":"Security","event_id":4625,"data":{"TargetUserName":"carol","IpAddress":"192.0.2.8"}}}' });
  assert.match(w.text, /user carol · from 192\.0\.2\.8/);
  const u = f({ family: 'vendor.new_thing', message: null, user: 'dave', data: '{"zz":1}' });
  assert.strictEqual(u.text, 'Event (vendor.new_thing): user dave');
});

test('malformed, cut-off, encoded and binary records are handled and flagged, never guessed', () => {
  const cut = f({ family: 'log', message: '{"msg":"disk almost full","details":{"path":"/var/lib/very/long' });
  assert.deepStrictEqual([cut.text, cut.source], ['disk almost full', 'structured']);
  assert.match(cut.warnings.join(' '), /incomplete or invalid/);
  const cut2 = f({ family: 'log', user: 'erin', message: '{"a":1,"b":' });
  assert.deepStrictEqual([cut2.text, cut2.source], ['Log record: user erin', 'composed']);
  const blob = f({ family: 'log', message: 'QUJD'.repeat(80), process: 'agent' });
  assert.deepStrictEqual([blob.source, /encoded or binary/.test(blob.warnings[0])], ['composed', true]);
  assert.strictEqual(f({ family: 'log', message: '\u0001\u0002\u0003\u0004\u0005\u0006abc' }).source, 'none');
  assert.match(f({ family: 'fim', message: '', data: '{"path":"/etc/x' }).warnings.join(' '), /structured data .* incomplete or invalid/);
});

test('nothing to say: says so; wrong types never throw', () => {
  const r = f({ family: 'log' });
  assert.deepStrictEqual([r.source, r.text], ['none', 'Log record: no readable details were recorded. Open the event to see what is stored.']);
  for (const bad of [null, undefined, 7, 'x', [], {}, { message: 12, data: 5, raw: false, family: {} }, { message: '[1,2,3]' }, { message: '{' }, { data: { user: { nested: true } } }]) assert.ok(typeof f(bad).text === 'string', JSON.stringify(bad));
});

test('raw record is the last resort', () => {
  const r = f({ family: 'log', message: '', raw: 'kernel: something odd happened\nsecond line' });
  assert.deepStrictEqual([r.source, r.text], ['raw', 'kernel: something odd happened']);
});

test('display text hides credentials and control codes, and secret-named fields are never summarised', () => {
  const r = f({ family: 'log', message: '\u001b[31mlogin password=hunter2 token: abc123 Authorization: Bearer abcdefghijklmnop https://u:p4ss@host/x\u001b[0m' });
  assert.ok(!/hunter2|abc123|abcdefghijklmnop|p4ss|\u001b/.test(r.text), r.text);
  const c = f({ family: 'log', message: '{"action":"set","api_key":"SECRETVALUE","password":"pw","path":"/x"}' });
  assert.ok(!/SECRETVALUE|"pw"/.test(c.text), c.text);
});

test('lists get one bounded line; the event page keeps line breaks and more text', () => {
  const long = 'line one\nline two ' + 'x '.repeat(600);
  const a = f({ family: 'log', message: long });
  assert.ok(a.truncated && a.text.length <= 320 && !a.text.includes('\n'));
  const b = readableDoc({ family: 'log', message: long }, 'events');
  assert.ok(!b.truncated && b.text.includes('\n'));
  assert.strictEqual(readableDoc({ full_log: '{"msg":"from the alert log"}', context: '{}' }, 'alerts').text, 'from the alert log');
});

test('formatting never changes the record it is given', () => {
  const row = { family: 'log', message: '{"msg":"a"}', raw: '{"msg":"a"}', data: '{"decoded":{}}' }; const before = JSON.stringify(row);
  f(row); readableDoc(row, 'events');
  assert.strictEqual(JSON.stringify(row), before);
});

test('helper columns are removed and the requested columns are untouched', () => {
  const [r] = attachReadable([{ _id: '1', ts: 't', message: '{"msg":"hello"}', _fm_family: 'log', _fm_message: '{"msg":"hello"}' }]);
  assert.deepStrictEqual(Object.keys(r).sort(), ['_id', 'message', 'readable', 'ts']);
  assert.strictEqual(r.message, '{"msg":"hello"}');
  assert.strictEqual(r.readable.text, 'hello');
  assert.ok(helperSelect('events').split(', ').every((x) => / AS _fm_/.test(x) || !x.includes(' AS ')));
});

// ---- the routes, with a stand-in database
const ch = require(path.join(SRC, 'ch'));
function routes(mod) { const t = {}; const app = { get: (p, ...fns) => { t[p] = fns[fns.length - 1]; }, post: () => {} }; require(path.join(SRC, 'routes', mod))(app, (perm, fn, o) => [o ? Object.assign(fn, { opts: o }) : fn]); return t; }

test('search: same filters, order and paging as before, readable added; CSV columns do not change', async () => {
  const seen = [];
  ch.query = async (sql, params) => { seen.push({ sql, params }); if (/^SELECT count\(\) AS n/.test(sql)) return [{ n: 1 }]; if (/AS t, count/.test(sql)) return [];
    if (/AS _fm_id/.test(sql)) return [{ _fm_id: 'e1', _fm_family: 'log', _fm_message: '{"msg":"m"}' }];
    return [{ _id: 'e1', ts: '2026-11-25 10:00:00.000', message: '{"msg":"m"}', _fm_ms: '1795600800000', _fm_asset: 'a1', _fm_fam: 'log' }]; };
  const t = routes('discover');
  const out = await t['/discover']({ query: { index: 'events', q: 'user:root', range: '24h', offset: '50', limit: '25', order: 'asc' } });
  const page = seen[0];
  assert.match(page.sql, /ORDER BY ts ASC LIMIT \{lim:UInt32\} OFFSET \{off:UInt32\}$/);
  assert.deepStrictEqual([page.params.off, page.params.lim], [50, 25]);
  assert.match(page.sql, /user = \{q0:String\}/);
  assert.strictEqual(out.rows[0].message, '{"msg":"m"}');
  assert.strictEqual(out.rows[0].readable.text, 'm');
  assert.ok(!out.columns.some((c) => c.startsWith('_fm_') || c === 'readable'));
  assert.ok(!t['/discover'].opts.csv.columns(out).some((c) => c.startsWith('_fm_') || c === 'readable'));
  assert.ok(!Object.keys(out.rows[0]).some((k) => k.startsWith('_fm_')), 'helper keys never reach the client');
  // the query that sorts every match must not read the large text columns; they are read afterwards, for the rows on the page only
  assert.ok(!/substringUTF8/.test(page.sql));
  const extra = seen.find((x) => /AS _fm_id/.test(x.sql));
  assert.match(extra.sql, /family IN .*asset_id IN .*ts >= .*ts <= .*event_id IN \{fm_ids:Array\(String\)\}/s);
  assert.deepStrictEqual([extra.params.fm_ids, extra.params.fm_from, extra.params.fm_to, extra.params.fm_assets, extra.params.fm_fams], [['e1'], 1795600800000, 1795600800000, ['a1'], ['log']]);
});

test('list pages: an empty page needs no second read; a row that vanished between the reads keeps its stored message', async () => {
  const { readablePage } = require(path.join(SRC, 'eventfmt'));
  let calls = 0; const db = { query: async () => { calls++; return []; } };
  const at = { index: 'events', table: 'siem.events', idColumn: 'event_id', rowId: 'event_id' };
  assert.deepStrictEqual(await readablePage(db, [], at), []);
  assert.strictEqual(calls, 0);
  const [r] = await readablePage(db, [{ event_id: 'gone', message: 'still the stored text', _fm_ms: '1', _fm_asset: 'a' }], at);
  assert.deepStrictEqual([r.event_id, r.readable.text, r.readable.source, '_fm_ms' in r], ['gone', 'still the stored text', 'message', false]);
});

test('Security Events list: the sorting query stays narrow and the readable message is still added', async () => {
  const seen = []; ch.query = async (sql) => { seen.push(sql); if (/^SELECT count/.test(sql)) return [{ n: 1 }]; if (/AS _fm_id/.test(sql)) return [{ _fm_id: 'e9', _fm_family: 'log', _fm_message: '', _fm_raw: 'raw line only' }]; return [{ event_id: 'e9', message: '', _fm_ms: '5', _fm_asset: 'a' }]; };
  const out = await routes('security')['/events']({ query: { range: '24h' } });
  assert.ok(!/substringUTF8/.test(seen[0]));
  assert.deepStrictEqual([out.rows[0].readable.text, out.rows[0].readable.source], ['raw line only', 'raw']);
});

test('event detail: structured data that is not valid JSON is returned as stored, not dropped', async () => {
  const stored = '{"decoded":{"a":"cut';
  ch.query = async (sql) => (/FROM siem\.events WHERE event_id = /.test(sql) ? [{ event_id: 'e1', ts: 't', asset_id: 'a', family: 'log', message: 'm', data: stored, raw: 'r' }] : []);
  const out = await routes('security')['/events/:id']({ params: { id: 'e1' }, query: {} });
  assert.deepStrictEqual([out.data_status, out.event.data, out.event.raw, out.readable.text], ['text', stored, 'r', 'm']);
});

test('stored document: returned unaltered next to the readable version; unknown id is a 404', async () => {
  const doc = { event_id: 'e1', family: 'log', message: '{"msg":"kept"}', data: '{}', raw: 'raw line' };
  ch.query = async (sql, p) => (p.id === 'e1' ? [{ ...doc }] : []);
  const t = routes('discover');
  const out = await t['/discover/doc']({ query: { index: 'events', id: 'e1' } });
  assert.deepStrictEqual(out.doc, doc);
  assert.strictEqual(out.readable.text, 'kept');
  assert.strictEqual((await t['/discover/doc']({ query: { index: 'events', id: 'nope' } })).__status, 404);
});

test('plain words search every stored text a readable message can come from; field searches are unchanged', async () => {
  const seen = []; ch.query = async (sql, params) => { seen.push({ sql, params }); return /^SELECT count/.test(sql) ? [{ n: 0 }] : []; };
  await routes('discover')['/discover']({ query: { index: 'events', q: 'alice' } });
  for (const col of ['message', 'rule_description', 'raw', 'data', 'user', 'process', 'src_ip', 'dst_ip', 'hostname']) assert.ok(seen[0].sql.includes(`positionCaseInsensitive(${col}, {q0:String}) > 0`), col);
  assert.strictEqual(seen[0].params.q0, 'alice');
  seen.length = 0;
  await routes('discover')['/discover']({ query: { index: 'events', q: 'user:alice' } });
  assert.ok(seen[0].sql.includes('user = {q0:String}') && !seen[0].sql.includes('positionCaseInsensitive'));
  seen.length = 0;
  await routes('security')['/events']({ query: { q: 'alice' } });
  assert.ok(seen[0].sql.includes('positionCaseInsensitive(data, {f_q:String}) > 0'));
});

test('asof freezes the end of a relative range and can never move it into the future', () => {
  const { timeRange } = require(path.join(SRC, 'filters'));
  const t = timeRange({ query: { range: '24h', asof: '2026-01-10T12:00:00.000Z' } });
  assert.deepStrictEqual([t.from, t.to], ['2026-01-09 12:00:00.000', '2026-01-10 12:00:00.000']);
  const now = Date.now(); const future = timeRange({ query: { range: '1h', asof: new Date(now + 86400000).toISOString() } });
  assert.ok(Date.parse(future.to.replace(' ', 'T') + 'Z') <= now + 2000);
  assert.ok(Date.parse(timeRange({ query: { asof: 'rubbish' } }).to.replace(' ', 'T') + 'Z') >= now - 2000);
  const custom = timeRange({ query: { from: '2026-01-01T00:00:00Z', to: '2026-01-02T00:00:00Z', asof: '2025-01-01T00:00:00Z' } });
  assert.strictEqual(custom.to, '2026-01-02 00:00:00.000');
});

test('downloading a record writes an audit entry, and only when something is sent', async () => {
  const audit = require(path.join(SRC, 'audit')); const entries = []; const real = audit.log; audit.log = (req, action, resource, detail) => entries.push([action, resource, detail]);
  try {
    ch.query = async (sql, p) => (p.id === 'e1' ? [{ event_id: 'e1', raw: 'r' }] : []);
    const t = routes('discover');
    const ok = await t['/discover/export']({ query: { index: 'events', id: 'e1' } });
    assert.strictEqual(ok.__file.name, 'kavach-event-e1.json');
    assert.deepStrictEqual(JSON.parse(ok.__file.body), { event_id: 'e1', raw: 'r' });
    assert.strictEqual((await t['/discover/export']({ query: { index: 'events', id: 'missing' } })).__status, 404);
    assert.deepStrictEqual(entries, [['export.json', 'events:e1', '1 record']]);
  } finally { audit.log = real; }
});

test('system logs: readable message never comes from the raw record, and the download withholds raw without the permission', async () => {
  const audit = require(path.join(SRC, 'audit')); const entries = []; const real = audit.log; audit.log = (req, action, resource, detail) => entries.push([action, detail]);
  try {
    const rec = { event_id: 'syslog-0001', ts: '2026-11-25 10:00:00.000', asset_id: 'a', hostname: 'h', level: 3, severity: 0, message: '', raw: 'RAWONLY secret line', user: 'bob', process: '', src_ip: '', truncated: 0, synthetic: 0 };
    ch.query = async (sql) => (/FROM siem\.system_logs WHERE event_id/.test(sql) ? [{ ...rec }] : []);
    const t = routes('syslogs');
    for (const [role, sees] of [['viewer', false], ['analyst', true]]) {
      const out = await t['/syslogs/export']({ query: { id: rec.event_id }, user: { name: 'u', role } });
      assert.strictEqual(out.__file.body.includes('RAWONLY'), sees, role);
      const doc = await t['/syslogs/doc']({ query: { id: rec.event_id }, user: { name: 'u', role } });
      assert.ok(!doc.readable.text.includes('RAWONLY'), role);
      assert.strictEqual(doc.readable.text, 'Log record: user bob · on h');
    }
    assert.deepStrictEqual(entries.filter((e) => e[0] === 'export.json').map((e) => e[1]), ['1 record, raw withheld', '1 record, raw included']);
  } finally { audit.log = real; }
});

test('Docker runtime events carry a readable message', async () => {
  ch.query = async (sql) => { assert.match(sql, /_fm_message/); return [{ event_id: 'c1', message: '', _fm_family: 'container.runtime', _fm_data: '{"name":"web","action":"exec"}', _fm_message: '' }]; };
  const out = await routes('infra')['/containers/runtime']({ query: {} });
  assert.match(out.rows[0].readable.text, /Container activity: exec/);
});
