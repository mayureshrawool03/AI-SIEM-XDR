'use strict';
// Security reports (src/report, src/routes/reports.js): filters, time buckets, "no data" versus zero, signing, the section queries (with a stand-in database) and the PDF itself.
const test = require('node:test');
const assert = require('node:assert');
const zlib = require('zlib');
const M = require('../src/report/model');
const { renderReport } = require('../src/report/render');
const { encodable, wrap, textWidth } = require('../src/report/pdf');
const ch = require('../src/ch');
const collect = require('../src/report/collect');

const NOW = Date.parse('2026-11-25T10:00:00Z');
const SECRET = 'unit-test-secret-unit-test-secret-0001';
const manifest = (over = {}, filters = {}) => ({ v: 1, report_id: 'RPT-20261125-AAAA0000', title: 'Weekly review', notes: [], generated_ms: NOW, requested_by: 'analyst', window: { preset: '7d', from_ms: NOW - 7 * 86400000, to_ms: NOW },
  filters: { hosts: [], severity: [], families: [], incident_status: [], demo: 'include', ...filters }, data_since: { events: NOW - 30 * 86400000, alerts: NOW - 30 * 86400000 }, ...over });
/** the text drawn on each page of a PDF made by report/pdf.js */
function pagesOf(buf) {
  const out = []; let at = 0; const s = buf.toString('latin1');
  for (;;) {
    const m = /<< \/Length (\d+) \/Filter \/FlateDecode >>\nstream\n/g; m.lastIndex = at; const hit = m.exec(s); if (!hit) break;
    const start = hit.index + hit[0].length; const ops = zlib.inflateSync(buf.subarray(start, start + Number(hit[1]))).toString('latin1'); at = start + Number(hit[1]);
    out.push([...ops.matchAll(/BT \/F\d ([\d.]+) Tf [\d. ]+ rg 1 0 0 1 (-?[\d.]+) (-?[\d.]+) Tm <([0-9a-f]*)> Tj ET/g)].map((t) => ({ size: Number(t[1]), x: Number(t[2]), y: Number(t[3]), text: Buffer.from(t[4], 'hex').toString('latin1') })));
  }
  return out;
}
const allText = (buf) => pagesOf(buf).flat().map((t) => t.text).join('\n');

test('filters: unknown or invalid values are refused, never silently dropped', () => {
  for (const [body, field] of [[{ severity: ['urgent'] }, 'severity'], [{ incident_status: ['open'] }, 'incident_status'], [{ families: ["x') --"] }, 'families'], [{ range: 'constructor' }, 'range'], [{ demo: 'maybe' }, 'demo'], [{ colour: 'red' }, 'colour'],
    [{ hosts: 'a' }, 'hosts'], [{ hosts: Array.from({ length: 51 }, (_, i) => 'h' + i) }, 'hosts'], [{ title: ['a'] }, 'title'], [{ range: 'custom', from: 'yesterday', to: '2026-11-25T10:00' }, 'from'],
    [{ range: 'custom', from: '2026-11-25T10:00', to: '2026-11-24T10:00' }, 'from'], [{ range: 'custom', from: '2030-01-01T00:00', to: '2030-01-02T00:00' }, 'from'], [{ range: 'custom', from: '2026-01-01T00:00', to: '2026-11-01T00:00' }, 'from']]) {
    assert.throws(() => M.parseRequest(body, NOW), (e) => e instanceof M.Invalid && e.field === field, JSON.stringify(body));
  }
});
test('filters: custom times are IST, a future end is cut to now and the report says so', () => {
  const r = M.parseRequest({ range: 'custom', from: '2026-11-25T00:00', to: '2026-11-30T00:00', severity: ['low', 'critical', 'low'] }, NOW);
  assert.strictEqual(new Date(r.window.from_ms).toISOString(), '2026-11-24T18:30:00.000Z');
  assert.strictEqual(r.window.to_ms, NOW); assert.match(r.notes[0], /chosen end was in the future/);
  assert.deepStrictEqual(r.filters.severity, ['critical', 'low']);
  assert.strictEqual(M.fmtTime(NOW), '25 Nov 2026, 15:30:00 IST');
});
test('every filter is listed, chosen or not, with the sections it changes', () => {
  const rows = M.filterRows(manifest({}, { hosts: [{ id: 'ag-1', name: 'web-01' }], severity: ['high'] }));
  assert.deepStrictEqual(rows.map((r) => r[0]), ['Hosts', 'Alert severity', 'Event types', 'Incident status', 'Demo data']);
  assert.strictEqual(rows[0][1], 'web-01 (ag-1)'); assert.strictEqual(rows[1][1], 'high'); assert.strictEqual(rows[2][1], 'All'); assert.ok(rows.every((r) => r[2]));
});
test('time chart: before the oldest stored record is "no data" (null), after it an empty bucket is 0', () => {
  const w = { from_ms: NOW - 7 * 86400000, to_ms: NOW }; const size = M.bucketSeconds(w.from_ms, w.to_ms); assert.strictEqual(size, 21600);
  const since = NOW - 2 * 86400000;
  const b = M.timeseries({ title: 't', unit: 'events', window: w, since_ms: since, keys: [['low', 'Low']], rows: [{ k: M.bucketIndex(NOW - 3600000, size), key: 'low', n: 5 }] });
  const v = b.series[0].values; assert.strictEqual(v[0], null); assert.ok(v.includes(0)); assert.strictEqual(b.series[0].total, 5); assert.strictEqual(v.reduce((a, x) => a + (x || 0), 0), 5); assert.match(b.note, /not zero/);
  const nothing = M.timeseries({ title: 't', unit: 'events', window: w, since_ms: null, keys: [['low', 'Low']], rows: [] });
  assert.ok(nothing.series[0].values.every((x) => x === null)); assert.match(nothing.note, /not a count of zero/);
  assert.ok(M.timeseries({ title: 't', unit: 'incidents', window: w, keys: [['low', 'Low']], rows: [] }).series[0].values.every((x) => x === 0));
});
test('daily bars start at midnight IST', () => {
  const w = { from_ms: NOW - 30 * 86400000, to_ms: NOW };
  const b = M.timeseries({ title: 't', unit: 'x', window: w, keys: [], rows: [] });
  assert.strictEqual(b.bucket_seconds, 86400); assert.ok(b.categories.every((c) => new Date(c.t).toISOString().endsWith('T18:30:00.000Z'))); assert.ok(b.categories.length <= 49);
});
test('nothing is left out without saying so: ranked bars and tables count what they do not list', () => {
  const b = M.bars({ title: 'x', unit: 'u', max: 2, items: [{ label: 'a', value: 5 }, { label: 'b', value: 3 }, { label: 'c', value: 2 }, { label: 'd', value: 1 }] });
  assert.match(b.note, /top 2 of 4\. The other 2 account for 3\./);
  assert.match(M.table({ title: 't', columns: [{ label: 'a' }], rows: [['1']], total: 250, order: 'newest first' }).note, /Showing 1 of 250 \(newest first\)\. The other 249/);
  assert.deepStrictEqual(M.table({ title: 't', columns: [{ label: 'a' }, { label: 'b' }], rows: [[null, 0]] }).rows[0], ['Not recorded', '0']);
});
test('credentials in free text are masked and long text is marked as cut', () => {
  assert.strictEqual(M.clip('login password=hunter2 now', 60), 'login password=[REDACTED] now');
  assert.ok(M.clip('x'.repeat(100), 10).endsWith('…'));
});
test('signing: bound to the user and the kind, and any change is rejected', () => {
  const text = JSON.stringify({ a: 1 }); const sig = M.sign(SECRET, 'section', 'ann', text);
  assert.deepStrictEqual(M.verify(SECRET, 'section', 'ann', text, sig), { a: 1 });
  for (const args of [['section', 'bob', text, sig], ['manifest', 'ann', text, sig], ['section', 'ann', '{"a":2}', sig], ['section', 'ann', text, sig.slice(0, -2) + 'xx'], ['section', 'ann', null, sig], ['section', 'ann', text, undefined]]) assert.strictEqual(M.verify(SECRET, ...args), null);
  assert.throws(() => M.sign('short', 'section', 'ann', text), /JWT_SECRET/);
});

// a stand-in database: answers by what the query reads
function fakeDb(overrides = {}) {
  const seen = []; const real = ch.query;
  ch.query = async (sql, params) => {
    seen.push({ sql, params });
    for (const [pattern, answer] of Object.entries(overrides)) if (new RegExp(pattern, 's').test(sql)) { if (answer instanceof Error) throw answer; return answer; }
    if (/AS first, count\(\) AS n/.test(sql)) return [{ first: '2026-11-01 00:00:00.000', n: 5 }];
    return /^SELECT count\(\) AS n FROM/.test(sql) ? [{ n: 0 }] : [];      // a real count() always answers with one row
  };
  return { seen, restore: () => { ch.query = real; } };
}
test('queries: values are bound, and ClickHouse must fail instead of returning part of an answer', async () => {
  const db = fakeDb(); const m = manifest({}, { hosts: [{ id: "a' OR 1=1", name: 'x' }], severity: ['high'], families: ['log'], incident_status: ['new'], demo: 'hide' });
  try { for (const [id] of M.SECTIONS) await collect.BUILD[id](m); } finally { db.restore(); }
  assert.ok(db.seen.length >= 14);
  for (const q of db.seen) { assert.ok(!q.sql.includes("OR 1=1"), q.sql); assert.match(q.sql, /read_overflow_mode = 'throw', result_overflow_mode = 'throw'/); for (const name of q.sql.matchAll(/\{(\w+):/g)) assert.ok(q.params && name[1] in q.params, `parameter ${name[1]} missing in ${q.sql.slice(0, 80)}`); }
  const ev = db.seen.find((q) => /FROM siem\.events WHERE/.test(q.sql)); assert.match(ev.sql, /family IN/); assert.match(ev.sql, /synthetic = 0/); assert.doesNotMatch(ev.sql, /severity >= 10 AND/);
  const al = db.seen.find((q) => /FROM siem\.alerts FINAL/.test(q.sql)); assert.match(al.sql, /level >= 10 AND level <= 12/); assert.doesNotMatch(al.sql, /family IN/);
});
test('an aggregate is never named after a column that the WHERE clause filters on', async () => {
  const db = fakeDb(); const m = manifest({}, { severity: ['critical'] });
  try { for (const [id] of M.SECTIONS) await collect.BUILD[id](m); } finally { db.restore(); }
  for (const q of db.seen) assert.doesNotMatch(q.sql, /(max|min|count|any)\([^)]*\) AS (level|ts|severity|status_ts|asset_id|family|synthetic)\b/i);
});
test('a failed read is "not available", never zero', async () => {
  const db = fakeDb({ 'FROM \\(SELECT incident_id, title': new Error('clickhouse: Code: 60. DB::Exception: Table siem.incidents does not exist. (UNKNOWN_TABLE)') });
  let s; try { s = await collect.BUILD.incidents(manifest()); } finally { db.restore(); }
  assert.strictEqual(s.status, 'unavailable'); assert.strictEqual(s.matched, null); assert.strictEqual(s.headline[0].value, null); assert.match(s.summary[0], /not available/); assert.match(s.blocks[0].reason, /migration/);
  assert.strictEqual(collect.reasonFor(new Error('Code: 497. ACCESS_DENIED')), "the API's database account is not allowed to read it");
  assert.match(collect.reasonFor(new Error('Code: 158. TOO_MANY_ROWS')), /too large/);
});
test('no events stored at all: the figure is missing, not 0', async () => {
  const db = fakeDb(); let s; try { s = await collect.BUILD.events(manifest({ data_since: { events: null, alerts: null } })); } finally { db.restore(); }
  assert.strictEqual(s.headline[0].value, null); assert.match(s.summary[0], /no events are stored at all/);
});
test('stored values that look like object properties print as themselves; same-named hosts get their id', async () => {
  const db = fakeDb({ 'GROUP BY action, status': [{ action: 'constructor', status: 'requested', n: 1 }], 'toString\\(created_ts\\)': [{ at: '2026-11-25 09:00:00.000', action: 'toString', target: 't', status: 'requested', requested_by: 'a' }],
    'FROM siem\\.alerts FINAL WHERE .*GROUP BY asset_id': [{ asset_id: 'ag-1', hostname: 'web-01', n: 2, critical: 1, high: 0 }, { asset_id: 'ag-2', hostname: 'web-01', n: 1, critical: 0, high: 0 }] });
  let r, h; try { r = await collect.BUILD.response(manifest()); h = await collect.BUILD.hosts(manifest()); } finally { db.restore(); }
  const json = JSON.stringify(r); assert.ok(json.includes('"constructor"') && json.includes('"toString"') && !json.includes('native code'));
  assert.deepStrictEqual(h.blocks.find((b) => b.type === 'table').rows.map((x) => x[0]), ['web-01 (ag-1)', 'web-01 (ag-2)']);
});

const sample = (rows = 3, name = 'web-01') => M.SECTIONS.map(([id]) => M.sectionResult(id, { matched: rows, headline: [{ label: id + ' total', value: rows }], summary: [`${id}: ${rows} records.`], blocks: [
  M.kpis([{ label: 'A', value: 0 }, { label: 'B', value: null }]),
  M.timeseries({ title: id + ' over time', unit: 'records', window: { from_ms: NOW - 7 * 86400000, to_ms: NOW }, since_ms: NOW - 86400000, keys: [['low', 'Low'], ['critical', 'Critical']], rows: [{ k: M.bucketIndex(NOW - 3600, 21600), key: 'critical', n: rows }] }),
  M.bars({ title: id + ' by host', unit: 'records', items: [{ label: name, value: rows }] }),
  M.table({ title: id + ' list', columns: [{ label: 'Row', w: 3 }, { label: 'Host', w: 3 }, { label: 'Detail', w: 4 }], rows: Array.from({ length: rows }, (_, i) => [`${id}-row-${i}`, name, 'detail '.repeat(1 + (i % 12))]) })] }));
test('PDF: title block, filters, summary, every table row, repeated headings and "Page X of Y"', () => {
  const sections = sample(90); const out = renderReport(manifest({}, { severity: ['high'] }), sections);
  assert.strictEqual(out.buffer.subarray(0, 8).toString(), '%PDF-1.4'); assert.ok(out.buffer.subarray(-6).toString().includes('%%EOF'));
  const pages = pagesOf(out.buffer); const text = allText(out.buffer);
  assert.strictEqual(pages.length, out.pages); assert.ok(out.pages > 12);
  for (const want of ['Weekly review', 'Period', 'Generated', '25 Nov 2026, 15:30:00 IST', 'Applied filters', 'Alert severity', 'Executive summary', 'About this report', 'Not available', 'events list (continued)']) assert.ok(text.includes(want), want);
  for (const [id] of M.SECTIONS) for (let i = 0; i < 90; i++) assert.ok(text.includes(`${id}-row-${i}\n`), `${id}-row-${i} is missing`);
  pages.forEach((p, i) => assert.ok(p.some((t) => t.text === `Page ${i + 1} of ${out.pages}`), 'page number ' + (i + 1)));
});
test('PDF: all text stays on the page and above the footer, also with very long unbroken names', () => {
  const long = 'host-' + 'abcdefghij'.repeat(30) + '.example.corp'; const out = renderReport(manifest({ title: 'T'.repeat(100) }, { hosts: Array.from({ length: 50 }, (_, i) => ({ id: 'agent-' + i, name: long.slice(0, 120) })) }), sample(40, long.slice(0, 90)));
  for (const [i, page] of pagesOf(out.buffer).entries()) for (const t of page) {
    const width = textWidth(t.text, t.size, false);
    assert.ok(t.x >= 25 && t.x + width <= 595.28 - 25, `page ${i + 1}: "${t.text.slice(0, 50)}" runs off the side (${t.x} + ${width})`);
    assert.ok(t.y >= 15 && t.y <= 841.89 - 12, `page ${i + 1}: "${t.text.slice(0, 50)}" runs off the page`);
    if (!/^Page \d|^RPT-/.test(t.text)) assert.ok(t.y > 40, `page ${i + 1}: "${t.text.slice(0, 50)}" is in the footer`);
  }
});
test('PDF: a row taller than a page is continued, with nothing lost', () => {
  const hosts = Array.from({ length: 50 }, (_, i) => ({ id: `agent-${i}-end`, name: 'very-long-host-name-'.repeat(5) + i }));
  const text = pagesOf(renderReport(manifest({}, { hosts }), sample(1)).buffer).flat().map((t) => t.text).join('').replace(/ /g, '');
  for (const h of hosts) assert.ok(text.includes(`(agent-${h.id.split('-')[1]}-end)`) || text.includes(h.id), h.id + ' is missing');
});
test('PDF: characters the font lacks are written as codes and reported; data cannot change the file structure', () => {
  assert.deepStrictEqual(encodable('a→b ≥ क'), { text: 'a->b >= [U+0915]', replaced: 1 });
  assert.deepStrictEqual(wrap('', 100, 9), ['']); assert.ok(wrap('x'.repeat(500), 100, 9).join('').length === 500);
  const nasty = ') Tj ET /JavaScript (app.alert(1)) endobj क'; const out = renderReport(manifest({ title: nasty }), sample(2, nasty));
  assert.ok(!out.buffer.toString('latin1').includes('/JavaScript (')); assert.ok(allText(out.buffer).includes('/JavaScript')); assert.ok(out.replaced > 0); assert.ok(allText(out.buffer).includes('not supported by the PDF font'));
});
test('PDF: an incomplete report and an empty report both say so', () => {
  const sections = sample(0); assert.strictEqual(M.executiveSummary(sections).empty, true);
  assert.ok(allText(renderReport(manifest(), sections).buffer).includes('No matching records were found'));
  sections[2] = M.failedSection('incidents', 'the data store returned an error', 'Incidents');
  const s = M.executiveSummary(sections); assert.deepStrictEqual(s.incomplete, ['Incidents']); assert.strictEqual(s.empty, false);
  const text = allText(renderReport(manifest(), sections).buffer); assert.ok(text.includes('This report is incomplete')); assert.ok(text.includes('NOT AVAILABLE'));
});

test('routes: plan -> sections -> PDF, and the PDF refuses missing, edited or foreign parts', async () => {
  process.env.JWT_SECRET = SECRET;
  const routes = {}; require('../src/routes/reports')({ get: (p, ...f) => { routes['GET ' + p] = f; }, post: (p, ...f) => { routes['POST ' + p] = f; } }, (perm, fn) => [perm, fn]);
  assert.deepStrictEqual(Object.values(routes).map((r) => r[0]), ['read', 'read', 'read', 'read']);
  const db = fakeDb(); const headers = {}; let sent = null;
  const res = { setHeader: (k, v) => { headers[k] = v; }, status() { return this; }, send(b) { sent = b; } };
  const call = (p, body, user = 'ann') => routes['POST ' + p][1]({ body, user: { name: user, role: 'viewer' }, id: 'r1', query: {} }, res);
  try {
    assert.strictEqual((await call('/reports/plan', { severity: ['x'] })).__status, 400);
    assert.strictEqual((await call('/reports/plan', { hosts: ['ghost'] })).__status, 400);
    const plan = await call('/reports/plan', { range: '24h' }); const base = { manifest: plan.manifest, signature: plan.signature };
    const parts = []; for (const s of plan.sections) parts.push(await call('/reports/section', { ...base, section: s.id }));
    assert.strictEqual((await call('/reports/section', { ...base, section: '__proto__' })).__status, 400);
    assert.strictEqual((await call('/reports/section', { ...base, section: 'events' }, 'bob')).__status, 400);
    assert.match((await call('/reports/pdf', { ...base, sections: parts.slice(1) })).error, /missing: Security events/);
    assert.strictEqual((await call('/reports/pdf', { ...base, sections: [{ ...parts[0], payload: parts[0].payload.replace('"ok"', '"OK"') }, ...parts.slice(1)] })).__status, 400);
    assert.strictEqual(await call('/reports/pdf', { ...base, sections: parts }), undefined);
    assert.strictEqual(headers['Content-Type'], 'application/pdf'); assert.match(headers['Content-Disposition'], /filename="kavach-security-report-\d{8}T\d{6}Z\.pdf"/); assert.strictEqual(sent.subarray(0, 5).toString(), '%PDF-');
    const old = { ...JSON.parse(plan.manifest), generated_ms: Date.now() - 7 * 3600000 }; const t = JSON.stringify(old);
    assert.strictEqual((await call('/reports/section', { manifest: t, signature: M.sign(SECRET, 'manifest', 'ann', t), section: 'events' })).__status, 410);
  } finally { db.restore(); }
});
