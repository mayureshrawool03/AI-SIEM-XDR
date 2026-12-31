'use strict';
// Event page navigation, kept search state and what the page shows. Run: cd frontend && npm test
const test = require('node:test');
const assert = require('node:assert');
const path = require('path');
const load = () => import(path.join(__dirname, '..', 'public', 'eventview.js'));
const BACK = '#/discover?index=events&q=user%3Aroot+and+severity+%3E%3D+10&range=7d&asset=ag-1&cols=ts%2Cmessage&order=asc&offset=100&limit=25';

test('an event link carries the whole search and gives it back unchanged', async () => {
  const V = await load();
  const link = V.eventHref('events', 'ev/1 &x', BACK);
  const p = new URLSearchParams(link.split('?')[1]);
  assert.strictEqual(p.get('id'), 'ev/1 &x');
  assert.deepStrictEqual(V.backTarget(Object.fromEntries(p)), { href: BACK, label: 'Back to Threat Hunting results', restored: true });
});

test('a shared link has only the event; opening it offers the search page of the same kind', async () => {
  const V = await load();
  assert.strictEqual(V.permalink('events', 'e1'), '#/event?id=e1');
  assert.strictEqual(V.permalink('alerts', 'al-1'), '#/event?index=alerts&id=al-1');
  assert.deepStrictEqual(V.backTarget({ index: 'alerts', id: 'al-1' }), { href: '#/discover?index=alerts', label: 'Go to Threat Hunting', restored: false });
});

test('a "back" address that is not a page of this console is ignored', async () => {
  const V = await load();
  for (const bad of ['javascript:alert(1)', 'https://evil.example/', '//evil.example', '#/../x', '#/discover?q=a b', '#/nothing', '#/constructor', 'data:text/html,x', '#/discover\\@evil', '#/event?id=1', '#/discover?' + 'a'.repeat(5000), null, 7]) {
    assert.strictEqual(V.safeBack(bad), '', String(bad).slice(0, 40));
    assert.ok(V.backTarget({ back: bad }).href.startsWith('#/discover'));
    assert.ok(!V.eventHref('events', 'e', bad).includes('back='));
  }
});

test('opening a nearby event from an event page keeps the original search', async () => {
  const V = await load();
  assert.strictEqual(V.originFor(V.eventHref('events', 'a', BACK)), BACK);
  assert.strictEqual(V.originFor(BACK), BACK);
  assert.deepStrictEqual(V.searchOf(BACK), { index: 'events', q: 'user:root and severity >= 10' });
  assert.strictEqual(V.searchOf('#/security-events?tab=events'), null);
});

test('scroll position and opened row come back once, and only on the same list', async () => {
  const V = await load();
  const mem = new Map(); const store = { getItem: (k) => mem.get(k) ?? null, setItem: (k, v) => mem.set(k, v), removeItem: (k) => mem.delete(k) };
  V.rememberPosition(store, BACK, 840.4, 'e7');
  assert.strictEqual(V.takePosition(store, '#/discover?q=other'), null);
  assert.deepStrictEqual(V.takePosition(store, BACK), { top: 840, id: 'e7' });
  assert.strictEqual(V.takePosition(store, BACK), null);
  const broken = { getItem: () => '{oops', setItem: () => { throw new Error('full'); }, removeItem: () => {} };
  V.rememberPosition(broken, BACK, 1, 'x'); assert.strictEqual(V.takePosition(broken, BACK), null);
});

test('the log message column shows the readable text without changing the rows from the API', async () => {
  const V = await load();
  assert.deepStrictEqual(V.displayColumns('events', ['ts', 'hostname', 'severity', 'rule_id', 'message']), ['ts', 'hostname', 'severity', 'message', 'rule_id']);
  assert.deepStrictEqual(V.displayColumns('events', ['ts', 'hostname']), ['ts', 'hostname']);          // a removed column stays removed
  assert.deepStrictEqual(V.displayColumns('alerts', ['ts', 'level', 'description', 'user']), ['ts', 'level', 'description', 'log_message', 'user']);
  const rows = [{ message: '{"msg":"a"}', readable: { text: 'a', source: 'structured' } }, { message: 'plain' }];
  const out = V.displayRows('events', rows);
  assert.deepStrictEqual([out[0].message, out[0].stored_message, out[1].message, rows[0].message], ['a', '{"msg":"a"}', 'plain', '{"msg":"a"}']);
});

test('result counts say what is on screen', async () => {
  const V = await load();
  assert.strictEqual(V.resultSummary(1415, 50, 50, 'events', 'desc'), 'Showing 51–100 of 1,415 matching events, newest first');
  assert.strictEqual(V.resultSummary(1, 0, 1, 'alerts', 'asc'), 'Showing 1–1 of 1 matching alert, oldest first');
  assert.strictEqual(V.resultSummary(0, 0, 0, 'events'), 'No matching events');
  assert.match(V.resultSummary(10, 100, 0, 'events'), /past the end/);
});

test('event page sections show missing values as missing, and keep zero', async () => {
  const V = await load();
  const s = V.sections({ ts: 't', family: 'log', severity: 0, hostname: 'h', user: '', mitre_ids: [], rule_id: '' }, 'events');
  const get = (id, label) => s.find((x) => x.id === id).rows.find((r) => r.label === label).value;
  assert.strictEqual(get('detection', 'Severity (0-15)'), '0');
  for (const [id, label] of [['source', 'User'], ['source', 'Source IP'], ['detection', 'MITRE techniques'], ['details', 'Decoder'], ['asset', 'Demo data']]) assert.strictEqual(get(id, label), null, label);
  assert.match(s.find((x) => x.id === 'detection').note, /No detection rule is recorded/);
  assert.match(V.sections({ severity: 12 }, 'events')[2].note, /set by another check/);
});

test('structured data: valid JSON is formatted, anything else is shown exactly as stored', async () => {
  const V = await load();
  assert.strictEqual(V.structuredData('{"a":1}').text, '{\n  "a": 1\n}');
  assert.deepStrictEqual(V.structuredData('{"a":"cut'), { kind: 'text', text: '{"a":"cut' });
  for (const e of ['', null, undefined, '{}', {}]) assert.strictEqual(V.structuredData(e).kind, 'empty');
});

test('the console still parses as a module and opens events on the full page, not in a drawer', () => {
  const fs = require('fs'); const { execFileSync } = require('child_process'); const os = require('os');
  const src = fs.readFileSync(path.join(__dirname, '..', 'public', 'app.js'), 'utf8');
  const tmp = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'app-')), 'app.mjs'); fs.writeFileSync(tmp, src);
  execFileSync(process.execPath, ['--check', tmp]);
  assert.match(src, /const PAGES = \{ event: eventPage,/);
  assert.ok(!src.includes('function docDrawer') && !/drawer\('Event'/.test(src));
});

test('opening a result freezes a relative window; custom ranges, other sites and a frozen window are left alone', async () => {
  const V = await load();
  const at = V.isoOf('2026-11-25 06:30:00.123');
  assert.strictEqual(at, '2026-11-25T06:30:00.123Z');
  const pinned = V.pinHash('#/discover?q=user%3Aroot&range=24h&offset=50', at);
  const p = new URLSearchParams(pinned.split('?')[1]);
  assert.deepStrictEqual([p.get('q'), p.get('range'), p.get('offset'), p.get('asof')], ['user:root', '24h', '50', at]);
  assert.strictEqual(V.pinHash(pinned, '2027-01-01T00:00:00.000Z'), pinned);
  const custom = '#/discover?from=2026-01-01T00%3A00%3A00Z&to=2026-01-02T00%3A00%3A00Z';
  assert.strictEqual(V.pinHash(custom, at), custom);
  assert.strictEqual(V.pinHash('javascript:alert(1)', at), 'javascript:alert(1)');
  assert.strictEqual(V.safeBack('javascript:alert(1)'), '');
  assert.strictEqual(V.pinHash('#/discover', ''), '#/discover');
  assert.strictEqual(V.isoOf('nonsense'), '');
});

test('unapplied search edits come back once, only for the search they were typed on, and only if well formed', async () => {
  const V = await load();
  const mem = new Map(); const store = { getItem: (k) => mem.get(k) ?? null, setItem: (k, v) => mem.set(k, v), removeItem: (k) => mem.delete(k) };
  const draft = { index: 'events', q: 'user:root', mode: 'builder', joiner: 'or', text: '', conds: [{ field: 'user', op: 'is', value: 'root' }, { field: 'src_ip', op: 'is', value: 'half-typ' }] };
  V.saveDraft(store, draft);
  assert.strictEqual(V.takeDraft(store, 'alerts', 'user:root'), null);
  assert.strictEqual(V.takeDraft(store, 'events', 'something else'), null);
  assert.deepStrictEqual(V.takeDraft(store, 'events', 'user:root').conds, draft.conds);
  assert.strictEqual(V.takeDraft(store, 'events', 'user:root'), null);
  V.saveDraft(store, { ...draft, mode: 'evil' }); assert.strictEqual(V.takeDraft(store, 'events', 'user:root'), null);
  V.saveDraft(store, draft); V.clearDraft(store); assert.strictEqual(V.takeDraft(store, 'events', 'user:root'), null);
});

test('columns that do not fit are folded, never dropped; essential ones stay', async () => {
  const V = await load();
  const specs = [{ key: 'ts', w: 170, keep: true }, { key: 'host', w: 150, prio: 1 }, { key: 'sev', w: 90, keep: true }, { key: 'msg', w: 280, flex: true }, { key: 'a', w: 200, prio: 11 }, { key: 'b', w: 100, prio: 12 }];
  for (const width of [300, 600, 700, 900, 5000]) {
    const r = V.fitColumns(width, specs);
    assert.deepStrictEqual([...r.shown, ...r.folded].sort(), specs.map((c) => c.key).sort(), String(width));
    assert.ok(['ts', 'sev', 'msg'].every((k) => r.shown.includes(k)));
    if (width >= 540) assert.ok(specs.filter((c) => r.shown.includes(c.key)).reduce((n, c) => n + c.w, 0) <= width);
  }
  assert.ok(V.fitColumns(700, specs).shown.includes('host'), 'higher priority is kept first');
  assert.deepStrictEqual(V.fitColumns(5000, specs).folded, []);
});

test('system log records have their own page links', async () => {
  const V = await load();
  assert.strictEqual(V.permalink('syslogs', 'abc12345'), '#/event?index=syslogs&id=abc12345');
  assert.strictEqual(V.backTarget({ index: 'syslogs' }).href, '#/syslogs');
  assert.strictEqual(V.backTarget({ index: 'syslogs', back: '#/syslogs?os=linux&offset=50' }).label, 'Back to System Logs');
});
