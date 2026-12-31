'use strict';
// Reports page logic (public/reports.js).
const test = require('node:test');
const assert = require('node:assert');
const path = require('path');
const load = () => import(path.join(__dirname, '..', 'public', 'reports.js'));
const NOW = Date.parse('2026-11-25T10:00:00Z');

test('form checks: custom dates in IST, order, length; presets need no dates', async () => {
  const R = await load(); const f = R.emptyForm();
  assert.deepStrictEqual(R.formProblems(f, { now: NOW }), {});
  assert.deepStrictEqual(Object.keys(R.formProblems({ ...f, range: 'custom' }, { now: NOW })), ['from', 'to']);
  assert.match(R.formProblems({ ...f, range: 'custom', from: '2026-11-25T12:00', to: '2026-11-24T12:00' }, { now: NOW }).to, /after the start/);
  assert.match(R.formProblems({ ...f, range: 'custom', from: '2026-11-25T16:00', to: '2026-11-26T12:00' }, { now: NOW }).from, /future/);      // 16:00 IST is after 15:30 IST (= NOW)
  assert.match(R.formProblems({ ...f, range: 'custom', from: '2026-01-01T00:00', to: '2026-11-01T00:00' }, { now: NOW }).to, /at most 92 days/);
  assert.ok(R.formProblems({ ...f, hosts: Array(51).fill('a') }, { now: NOW }).hosts);
});
test('request: from/to only for a custom range, blank title left out', async () => {
  const R = await load();
  assert.deepStrictEqual(Object.keys(R.requestBody({ ...R.emptyForm(), from: 'x', title: '  ' })), ['range', 'hosts', 'severity', 'families', 'incident_status']);
  const b = R.requestBody({ ...R.emptyForm(), range: 'custom', from: 'a', to: 'b', title: ' T ' }); assert.deepStrictEqual([b.from, b.to, b.title], ['a', 'b', 'T']);
  assert.deepStrictEqual(R.toggle(['a'], 'b', true), ['a', 'b']); assert.deepStrictEqual(R.toggle(['a', 'b'], 'a', false), ['b']);
});
test('hosts: search, and two hosts with one name stay distinguishable', async () => {
  const R = await load(); const hosts = R.hostLabels([{ id: 'ag-1', name: 'web' }, { id: 'ag-2', name: 'web' }, { id: 'ag-3', name: 'db' }]);
  assert.deepStrictEqual(hosts.map((h) => h.label), ['web (ag-1)', 'web (ag-2)', 'db']); assert.strictEqual(R.hostMatches(hosts, 'AG-3')[0].name, 'db');
});
test('progress counts finished sections only; request errors decide wait, restart or stop', async () => {
  const R = await load(); const steps = R.newSteps([{ id: 'a', title: 'A' }, { id: 'b', title: 'B' }, { id: 'c', title: 'C' }]);
  steps[0].state = 'ok'; steps[1].state = 'unavailable'; steps[2].state = 'running'; assert.deepStrictEqual(R.progressOf(steps), { done: 2, total: 3 });
  assert.deepStrictEqual([R.onError({ status: 429 }, 0), R.onError({ status: 429 }, 4), R.onError({ status: 410 }, 0), R.onError({ status: 400, code: 'invalid_report' }, 0), R.onError({ status: 500 }, 0), R.onError(new TypeError('offline'), 0)], ['wait', 'stop', 'restart', 'restart', 'stop', 'stop']);
});
test('the preview summary follows the same rule as the PDF', async () => {
  const R = await load(); const server = require(path.join(__dirname, '..', '..', 'backend', 'api', 'src', 'report', 'model.js'));
  const s = (status, matched) => ({ id: 'x', title: status, status, matched, summary: ['s ' + status], headline: [{ label: status, value: matched }] });
  for (const set of [[s('ok', 0), s('ok', 0)], [s('ok', 3), s('unavailable', null)], [s('partial', 0)], [s('unavailable', null)]]) assert.deepStrictEqual(R.executiveSummary(set), server.executiveSummary(set));
  assert.strictEqual(R.allUnavailable([s('unavailable', null)]), true); assert.strictEqual(R.allUnavailable([s('ok', 0)]), false);
  assert.deepStrictEqual([R.showValue(0), R.showValue(null), R.showValue(1568)], ['0', 'Not available', '1,568']);
});
test('chart: no-data columns are not zero bars, stacks add up, labels never overlap or leave the chart', async () => {
  const R = await load(); const n = 31;
  const block = { unit: 'alerts', categories: Array.from({ length: n }, (_, i) => ({ label: `${String(i + 1).padStart(2, '0')} Nov 12:00` })), series: [{ key: 'low', label: 'Low', total: 3, values: [null, 0, 3, ...Array(n - 3).fill(0)] }, { key: 'high', label: 'High', total: 1, values: [null, 0, 1, ...Array(n - 3).fill(0)] }] };
  const L = R.chartLayout(block);
  assert.strictEqual(L.columns[0].noData, true); assert.strictEqual(L.columns[0].total, null); assert.strictEqual(L.columns[1].noData, false); assert.strictEqual(L.columns[2].parts.length, 2); assert.strictEqual(L.columns[2].total, 4);
  for (const [i, l] of L.xLabels.entries()) { const half = (l.text.length * 6.2) / 2; assert.ok(l.x + half <= L.width + 0.01 && l.x - half >= 0); if (i) { const p = L.xLabels[i - 1]; assert.ok(l.x - half >= p.x + (p.text.length * 6.2) / 2, 'labels overlap'); } }
  assert.strictEqual(R.columnTitle(block, L.columns[0], 0), '01 Nov 12:00: no stored data'); assert.match(R.columnTitle(block, L.columns[2], 2), /4 alerts \(High 1, Low 3\)/);
  const zero = R.chartLayout({ ...block, series: [{ key: 'low', label: 'Low', values: Array(n).fill(0) }] }); assert.match(zero.message, /No matching alerts in this period \(0\)/);
  assert.strictEqual(R.chartLayout({ ...block, series: [{ key: 'low', label: 'Low', values: Array(n).fill(null) }] }).message, 'No stored data for this period');
  assert.strictEqual(R.fileNameFrom('attachment; filename="kavach-security-report-20261125T100000Z.pdf"'), 'kavach-security-report-20261125T100000Z.pdf'); assert.strictEqual(R.fileNameFrom('attachment; filename="../../x.sh"'), 'security-report.pdf');
});
